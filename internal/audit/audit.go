// Package audit implements the append-only, AEAD-encrypted, HMAC-chained
// audit logger for keylatch.
//
// Security invariants:
// - audit entries contain no value bytes, no DEKs, no wrapped keys.
// - audit --raw is blocked in LLM sessions (enforced at CLI layer).
// - each event is AEAD-sealed individually under the AuditDEK.
// - chain headers are unencrypted so VerifyChain works without the DEK.
package audit

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"time"

	"golang.org/x/crypto/hkdf"
)

// ChainSeed derives the secret a log's chain MAC key comes from:
// HKDF(secret, salt, "keylatch/audit/v1"). secret is the KEK-wrapped audit key,
// so the seed cannot be recomputed from the audit salt, which is a readable
// file. It is independent of the vault DEK.
func ChainSeed(secret, salt []byte) []byte {
	r := hkdf.New(sha256.New, secret, salt, []byte("keylatch/audit/v1"))
	seed := make([]byte, 32)
	_, _ = io.ReadFull(r, seed)
	return seed
}

// DeriveChainMACKey derives the 32-byte HMAC chain key from seed (see
// ChainSeed). The key does not depend on the DEK, so VerifyChain works in
// header-only mode.
func DeriveChainMACKey(seed []byte) []byte {
	r := hkdf.New(sha256.New, seed, nil, []byte("keylatch/audit/mac-key/v1"))
	key := make([]byte, 32)
	_, _ = io.ReadFull(r, key)
	return key
}

// Action identifies what operation was performed.
type Action string

// Outcome describes the result of an action.
type Outcome string

const (
	// Outcome constants.
	OutcomeOK     Outcome = "ok"
	OutcomeDenied Outcome = "denied"
	OutcomeError  Outcome = "error"
	OutcomeWarn   Outcome = "warn"
)

// Action constants — all actions plus forward-compat stubs.
const (
	// — vault operations.
	ActionWrite   Action = "write"
	ActionRead    Action = "read"
	ActionDelete  Action = "delete"
	ActionList    Action = "list"
	ActionDecrypt Action = "decrypt"
	ActionEncrypt Action = "encrypt"
	ActionRevoke  Action = "revoke"
	ActionRotate  Action = "rotate"

	// — keyring operations.
	ActionKeyringInit Action = "keyring_init"
	ActionKEKRotate   Action = "kek_rotate"
	ActionTermDestroy Action = "term_destroy"

	// — audit operations.
	ActionAuditRotate Action = "audit_rotate"
	ActionAuditVerify Action = "audit_verify"
	ActionAuditRead   Action = "audit_read"

	// forward-compat stubs.
	ActionPolicyCheck Action = "policy_check"
	ActionTokenIssue  Action = "token_issue"
	ActionTokenRevoke Action = "token_revoke"

	// trust operations.
	ActionTrustUnwrap    Action = "trust_unwrap"
	ActionTrustEnroll    Action = "trust_enroll"
	ActionTrustRevoke    Action = "trust_revoke"
	ActionTrustChallenge Action = "trust_challenge"
	ActionTrustApprove   Action = "trust_approve"

	// forward-compat stubs.
	ActionShare    Action = "share"
	ActionUnshare  Action = "unshare"
	ActionDelegate Action = "delegate"

	// gateway actions.
	ActionGatewayCall         Action = "gateway_call"
	ActionGatewayTokenMint    Action = "gateway_token_mint"
	ActionGatewayTokenRevoke  Action = "gateway_token_revoke"
	ActionSubstitutionBlocked Action = "substitution_blocked"

	// broker actions.
	ActionBrokerExchange            Action = "broker.exchange"
	ActionBrokerCacheHit            Action = "broker.cache_hit"
	ActionDirectRunCredentialAccess Action = "broker.direct_run_credential_access"
	ActionDirectRunBlocked          Action = "broker.direct_run_blocked"

	// child-env hygiene actions.
	// ActionChildEnvFilter records that KEYLATCH_* vars were stripped from the
	// child process environment. Extra.stripped_vars lists the names (not values)
	// of the removed variables.
	ActionChildEnvFilter Action = "child_env.filter"
	// ActionCleanEnv records that --clean-env was applied, reducing the child
	// process environment to a minimal allowlist. Extra.preserved_vars lists
	// the names retained; Extra.stripped_count is the number removed.
	ActionCleanEnv Action = "child_env.clean"

	// operating-mode actions.
	// ActionCanaryInjected records that a canary token was injected into the child
	// environment. Extra.provider holds the provider slug; Extra.session_id holds
	// the actor identity. The canary token value is never logged.
	ActionCanaryInjected Action = "canary.injected"

	// sandbox actions.
	// ActionSandboxLaunched records a successful sandbox launch.
	// Extra.executable_sha256 holds the verified
	// hash; Extra.executable holds the path (not the value).
	ActionSandboxLaunched Action = "sandbox.launched"
	// ActionSandboxLaunchRefused records a refused sandbox launch due to a hash
	// mismatch, missing feature flag, or bwrap absence. Extra.reason describes
	// the refusal; expected/actual hold hashes when relevant.
	ActionSandboxLaunchRefused Action = "sandbox.launch_refused"
	// ActionSandboxDenyApplied records that the deny-list was applied for a
	// sandbox run. Extra.denied_paths lists the paths (no values).
	ActionSandboxDenyApplied Action = "sandbox.deny_applied"

	// placeholder proxy actions. Extra carries provider, field, host and a
	// short reason; never a placeholder or a credential value.
	ActionPlaceholderMisuse Action = "placeholder.misuse"
	ActionProxySubstituted  Action = "proxy.substituted"
	ActionEgressDenied      Action = "egress.denied"
	ActionProxySession      Action = "proxy.session"

	// ActionEgressSession records a per-job egress session's life and totals; never a value.
	ActionEgressSession Action = "egress.session"
	// ActionEgressPolicy records a live allowlist change with its added and removed hosts.
	ActionEgressPolicy Action = "egress.policy"

	// ActionAdapterConnection records a protocol adapter connection: opened,
	// refused for a wrong session token, or failed upstream. Extra carries the
	// provider, adapter kind, upstream host and a short reason.
	ActionAdapterConnection Action = "adapter.connection"

	// ActionKeyOperation records a sign, verify, encrypt, decrypt or ssh
	// signing request served from a key that never leaves the daemon.
	// Extra holds the operation, algorithm, connection, field, caller kind and
	// the SHA-256 of the input; never the key or the data.
	ActionKeyOperation Action = "key.operation"

	// ActionKeyPolicyChange records an allow or revoke on the key operation
	// allowlist, including refused attempts. Extra holds a digest-free summary
	// of the entry before and after; never a key or a secret path.
	ActionKeyPolicyChange Action = "key.policy_change"
)

// Emitter is a minimal interface for components that need to emit audit events
// without holding a full *Logger reference. *Logger satisfies this interface.
type Emitter interface {
	Emit(ctx context.Context, e Event) error
}

// loggerEmitter wraps *Logger to satisfy Emitter.
type loggerEmitter struct {
	l *Logger
}

// AsEmitter wraps l as an Emitter. Returns nil if l is nil.
func AsEmitter(l *Logger) Emitter {
	if l == nil {
		return nil
	}
	return &loggerEmitter{l: l}
}

func (le *loggerEmitter) Emit(ctx context.Context, e Event) error {
	return le.l.Log(ctx, e)
}

func (le *loggerEmitter) Ready() error {
	return le.l.Ready()
}

// ReadyChecker is implemented by emitters that can tell, before an
// operation runs, whether its audit event could be written.
type ReadyChecker interface {
	Ready() error
}

// ErrNotConfigured is returned by Ready for a nil emitter: an operation
// with no audit log attached is not audited, so it is not ready.
var ErrNotConfigured = fmt.Errorf("%w: no audit log is configured", ErrUnavailable)

// Ready reports whether e can record events now. A nil emitter is never
// ready. Emitters that cannot tell are assumed ready; their Emit error is
// still checked afterwards.
func Ready(e Emitter) error {
	if e == nil {
		return ErrNotConfigured
	}
	if rc, ok := e.(ReadyChecker); ok {
		return rc.Ready()
	}
	return nil
}

// Event is an audit log entry. All fields are value-free: paths identify
// secrets by location only, and Accessor/Actor are HMAC'd identifiers —
// no raw secret value or plaintext identity is ever recorded.
type Event struct {
	// Timestamp is the RFC3339Nano time of the event.
	Timestamp time.Time `json:"ts"`

	// Action is what operation was performed.
	Action Action `json:"action"`

	// Outcome is the result.
	Outcome Outcome `json:"outcome"`

	// Path is the canonical secret path (value-free — path only, not value).
	Path string `json:"path,omitempty"`

	// Accessor is the HMAC'd accessor identifier.
	Accessor string `json:"accessor,omitempty"`

	// Actor is the HMAC'd user/process identity.
	Actor string `json:"actor,omitempty"`

	// RuntimeMode is the execution context ("cli", "launchd", "mcp", etc.).
	RuntimeMode string `json:"runtime_mode,omitempty"`

	// Backend identifies which backend was used ("file", "keychain", etc.).
	Backend string `json:"backend,omitempty"`

	// BackendID is the stable backend instance ID (from backend.ID()).
	BackendID string `json:"backend_id,omitempty"`

	// KeyTerm is the key term used for this operation.
	KeyTerm int `json:"key_term,omitempty"`

	// ReceiptID is an opaque receipt identifier for cross-referencing.
	ReceiptID string `json:"receipt_id,omitempty"`

	// Extra holds additional safe fields filtered by SafeLogFields.
	Extra map[string]any `json:"extra,omitempty"`

	// ServiceName identifies the service that triggered this event.
	ServiceName string `json:"service,omitempty"`
}

// Exporter is a forward-compat interface for SIEM exporters.
// Registered via RegisterExporter; nil-safe hook in Logger.
type Exporter interface {
	// Export receives a sealed audit line (ciphertext, not plaintext).
	// It must not block for more than a few milliseconds.
	Export(sealedLine []byte)
}

var (
	activeExporter     Exporter
	activeExporterOnce sync.Mutex
)

// RegisterExporter sets the active exporter. nil disables export.
func RegisterExporter(e Exporter) {
	activeExporterOnce.Lock()
	activeExporter = e
	activeExporterOnce.Unlock()
}

// Sentinel errors.
var (
	ErrSaltUnavailable  = errors.New("audit: salt unavailable")
	ErrLogCorrupt       = errors.New("audit: log corrupt")
	ErrAuditFsyncFailed = errors.New("audit: fsync failed")
	ErrLogClosed        = errors.New("audit: log closed")
	// ErrUnavailable means no audit file can be written. Operations that
	// must be audited are refused while it is returned.
	ErrUnavailable = errors.New("audit: log unavailable")
)

// rotateRetryInterval spaces out rotation attempts after one fails; until
// then events keep going to the current file.
const rotateRetryInterval = time.Minute

// UnsafeDirError reports an audit log directory that other users can
// access.
type UnsafeDirError struct {
	Dir  string
	Mode os.FileMode
}

func (e *UnsafeDirError) Error() string {
	return fmt.Sprintf("audit: parent directory %s has unsafe permissions %04o (want 0700)", e.Dir, e.Mode)
}

// maxLogSize is the default size cap for auto-rotation (5 MiB).
const maxLogSize = 5 * 1024 * 1024

// DefaultRetainFiles is how many rotated generations (audit.log.1 …) are kept.
const DefaultRetainFiles = 20

// Logger is an append-only audit log writer.
type Logger struct {
	mu sync.Mutex

	path        string
	file        *os.File
	salt        []byte
	auditDEK    []byte
	readKeys    [][]byte
	chainMACKey []byte

	// Chain state (protected by mu).
	seq      int64
	prevHMAC string

	maxSize     int64
	retainFiles int

	// closed is set by Close; file is nil without closed only when the log
	// could not be reopened, and every write retries opening it.
	closed bool
	// nextRotate holds back rotation retries after a failed rotation.
	nextRotate time.Time

	// openFile opens the log file for appending; replaced in tests.
	openFile func(path string) (*os.File, error)

	// fsyncFailHook replaces every fsync of the log file; set in tests.
	fsyncFailHook func() error

	// pending counts events written since the last fsync. failed is the
	// first write or fsync error; once set, every write fails with it.
	pending int
	failed  error
	// dirty and full wake the syncer: a first unsynced event, and a full
	// batch. stop ends it and syncDone reports that it has.
	dirty     chan struct{}
	full      chan struct{}
	stop      chan struct{}
	syncDone  chan struct{}
	stopOnce  sync.Once
	syncEvery time.Duration

	// anchorSink receives the head hash every AnchorEvery events.
	anchorSink func(Head) error
}

func openLogFile(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_CREATE|os.O_RDWR|os.O_APPEND, 0o600) //nolint:gosec // G304: path is the configured audit log
}

// AddReadKeys registers older DEKs that events already in the log may be
// sealed with. New events are always sealed with the DEK given to Open.
func (l *Logger) AddReadKeys(keys ...[]byte) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.readKeys = append(l.readKeys, keys...)
}

func (l *Logger) keys() [][]byte {
	return append([][]byte{l.auditDEK}, l.readKeys...)
}

// Open opens or creates the audit log at path.
//
// salt is the 32-byte chain seed (see ChainSeed); it also keys the hashes of
// fields that are not allowlisted. auditDEK is the 32-byte key used to
// AEAD-seal each event.
//
// The parent directory must exist with mode 0o700.
// The log file is created with mode 0o600.
func Open(path string, salt []byte, auditDEK []byte) (*Logger, error) {
	// Validate parent directory mode.
	if err := validateParentDir(path); err != nil {
		return nil, err
	}

	if err := trimTornTail(path); err != nil {
		return nil, err
	}
	f, err := openLogFile(path)
	if err != nil {
		return nil, err
	}

	// The chain MAC key does not depend on the DEK, so VerifyChain works in
	// header-only mode.
	chainMACKey := DeriveChainMACKey(salt)

	l := &Logger{
		path:        path,
		file:        f,
		salt:        salt,
		auditDEK:    auditDEK,
		chainMACKey: chainMACKey,
		maxSize:     maxLogSize,
		retainFiles: DefaultRetainFiles,
		openFile:    openLogFile,
		dirty:       make(chan struct{}, 1),
		full:        make(chan struct{}, 1),
		stop:        make(chan struct{}),
		syncDone:    make(chan struct{}),
		syncEvery:   syncInterval,
	}

	// Seed chain state from the last line of an existing log.
	if err := l.seedChainState(); err != nil {
		_ = f.Close()
		return nil, err
	}

	go l.syncer()
	return l, nil
}

// SetRetainFiles sets how many rotated generations are kept; values below 1
// leave the setting unchanged.
func (l *Logger) SetRetainFiles(n int) {
	if n < 1 {
		return
	}
	l.mu.Lock()
	l.retainFiles = n
	l.mu.Unlock()
}

// Path returns the file path of the audit log.
func (l *Logger) Path() string {
	return l.path
}

// Close stops the background syncer, fsyncs what is still pending and closes
// the audit log file. It reports an fsync failure, now or earlier, and is safe
// to call more than once.
func (l *Logger) Close() error {
	l.stopOnce.Do(func() { close(l.stop) })
	<-l.syncDone
	l.mu.Lock()
	defer l.mu.Unlock()
	l.closed = true
	if l.file == nil {
		return l.failed
	}
	err := l.failed
	if err == nil {
		err = l.syncNow()
	}
	if cerr := l.file.Close(); err == nil {
		err = cerr
	}
	l.file = nil
	return err
}

// Ready reports whether events can be written now. It returns ErrLogClosed
// after Close and an ErrUnavailable error while the log file cannot be
// opened.
func (l *Logger) Ready() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.ensureFile()
}

// Log appends an audit event to the log.
// It seals the event under the AuditDEK, updates the HMAC chain and writes the
// line before returning. The fsync follows within syncInterval or syncBatch
// events, so a power cut can lose the last events but a crash of the process
// cannot. Once a write or fsync has failed, Log returns that error for good.
func (l *Logger) Log(_ context.Context, e Event) error {
	l.mu.Lock()
	defer l.mu.Unlock()

	return l.appendEvent(e)
}

// SummaryOpts controls which events are included in a Summary.
type SummaryOpts struct {
	Since     time.Time
	Service   string
	Path      string
	Action    Action
	Namespace string
}

// Summary contains aggregated (value-free) audit statistics.
type Summary struct {
	TotalEvents   int
	ByAction      map[Action]int
	ByOutcome     map[Outcome]int
	OldestEvent   time.Time
	NewestEvent   time.Time
	AccessorHMACs []string
}

// Summarize aggregates matching audit events from the log.
// Raw event bodies are never returned — only aggregate metadata.
func (l *Logger) Summarize(opts SummaryOpts) (Summary, error) {
	l.mu.Lock()
	defer l.mu.Unlock()

	return l.summarize(opts)
}

// Rotate moves the current log file to generation .1, shifting older
// generations, and opens a new log.
func (l *Logger) Rotate() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.rotate()
}

// validateParentDir checks that the parent directory of path has mode 0o700.
// Returns nil if the directory does not exist yet (caller will create it).
func validateParentDir(path string) error {
	dir := filepath.Dir(path)
	info, err := os.Stat(dir)
	if err != nil {
		// Directory doesn't exist yet; caller (Open) will create it.
		return nil
	}
	if runtime.GOOS != "windows" {
		// Windows NTFS ignores Unix permission bits — os.MkdirAll(path, 0o700)
		// reports 0777 on Windows so the check is meaningless there.
		if mode := info.Mode().Perm(); mode&0o077 != 0 {
			return &UnsafeDirError{Dir: dir, Mode: mode}
		}
	}
	return nil
}
