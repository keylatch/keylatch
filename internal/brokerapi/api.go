// Package brokerapi is the request and response vocabulary of the broker
// operations that ride the control socket's JSON framing: presence proofs,
// policy, secrets, audit, key rotation, migration and agent session
// registration. Decode is the only way a daemon turns bytes from a client into
// a Request, and it is strict: unknown fields, oversized values and malformed
// shapes are refused before any handler runs.
package brokerapi

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/keylatch/keylatch/internal/audit"
)

// Op names a broker operation. Every name contains a dot, so none collides
// with a control protocol operation.
type Op string

// Broker operations.
const (
	OpStatus        Op = "broker.status"
	OpPresenceBegin Op = "presence.begin"
	OpPolicyAccept  Op = "policy.accept"
	OpPolicyImport  Op = "policy.import"
	OpPolicyExport  Op = "policy.export"
	OpPolicyCheck   Op = "policy.check"
	OpSecretSet     Op = "secret.set"
	OpSecretDelete  Op = "secret.delete"
	OpSecretList    Op = "secret.list"
	// OpSecretExpiry records when the credential at a path expires. It
	// carries no value and needs presence.
	OpSecretExpiry Op = "secret.expiry" //nolint:gosec // G101: an operation name, not a credential
	// OpConnectionMeta returns one connection's metadata record: what the
	// connection is and which fields it holds, never a value.
	OpConnectionMeta Op = "connection.meta"
	OpAuditHead      Op = "audit.head"
	// OpAuditEvents returns the caller's own audit events. OpAuditVerify checks
	// the broker's audit chain and returns a summary with no events. Neither
	// needs presence.
	OpAuditEvents     Op = "audit.events"
	OpAuditVerify     Op = "audit.verify"
	OpMigrateImport   Op = "migrate.import"
	OpMigrateSources  Op = "migrate.import_sources"
	OpMigrateExport   Op = "migrate.export"
	OpRotateKeys      Op = "keys.rotate"
	OpSessionRegister Op = "session.register"
	OpSessionEnd      Op = "session.end"
	OpSessionVerify   Op = "session.verify"
	OpApprovalList    Op = "approval.list"
	OpApprovalDecide  Op = "approval.decide"

	OpServiceEnroll  Op = "service.enroll"
	OpServiceRevoke  Op = "service.revoke"
	OpServiceList    Op = "service.list"
	OpServiceRelease Op = "service.release"

	OpMachineIssue  Op = "machine.issue"
	OpMachineRevoke Op = "machine.revoke"
	OpMachineList   Op = "machine.list"
	OpMachineListen Op = "machine.listen"
)

var allOps = []Op{
	OpStatus, OpPresenceBegin, OpPolicyAccept, OpPolicyImport, OpPolicyExport, OpPolicyCheck,
	OpSecretSet, OpSecretDelete, OpSecretList, OpSecretExpiry, OpConnectionMeta, OpAuditHead, OpAuditEvents, OpAuditVerify, OpMigrateImport, OpMigrateSources, OpMigrateExport,
	OpRotateKeys, OpSessionRegister, OpSessionEnd, OpSessionVerify,
	OpServiceEnroll, OpServiceRevoke, OpServiceList, OpServiceRelease,
	OpMachineIssue, OpMachineRevoke, OpMachineList, OpMachineListen,
	OpApprovalList, OpApprovalDecide,
}

// Response codes.
const (
	CodeBadRequest       = "bad_request"
	CodeRefused          = "refused"
	CodeNotFound         = "not_found"
	CodeUnavailable      = "unavailable"
	CodePresenceRequired = "presence_required"
)

// Bounds on what a client may send.
const (
	MaxValue    = 1 << 20
	MaxAnswer   = 4 << 10
	MaxItems    = 10000
	MaxPathLen  = 512
	MaxFiles    = 256
	MaxFileSize = 1 << 20
	ProofLen    = 32
	// DefaultAuditEvents and MaxAuditEvents bound the events one audit.events
	// request returns.
	DefaultAuditEvents = 50
	MaxAuditEvents     = 1000
)

// Privileged reports whether op changes policy, secrets or keys, and so needs a
// presence proof bound to the request.
func Privileged(op Op) bool {
	switch op {
	case OpPolicyAccept, OpPolicyImport, OpSecretSet, OpSecretDelete, OpSecretExpiry, OpMigrateImport, OpMigrateSources, OpMigrateExport, OpRotateKeys,
		OpServiceEnroll, OpServiceRevoke, OpMachineIssue, OpMachineRevoke, OpMachineListen:
		return true
	}
	return false
}

// Request is one client message.
type Request struct {
	Op Op `json:"op"`
	// Proto and ClientVersion are the wire protocol revision and product
	// version of the client. The digest ignores them.
	Proto         int    `json:"proto,omitempty"`
	ClientVersion string `json:"client_version,omitempty"`
	// Signals and Ticket are the agent signals and session ticket from the
	// client's environment. They can only make the daemon stricter, and the
	// digest ignores them.
	Signals []string `json:"signals,omitempty"`
	Ticket  string   `json:"ticket,omitempty"`
	// Proof is a presence proof issued for exactly this request.
	Proof string `json:"proof,omitempty"`
	// Target is the privileged request OpPresenceBegin asks the human to approve.
	Target *Request `json:"target,omitempty"`
	// Answer is the human's answer to the platform's presence prompt as it
	// travels: a Windows Hello signature. The macOS dialog and the Windows
	// password prompt are shown by the broker's own helpers and send nothing
	// with the request. Only presence.begin takes one. The digest ignores it,
	// and the daemon never logs or audits it and clears it after use.
	Answer []byte `json:"answer,omitempty"`

	Path  string `json:"path,omitempty"`
	Value []byte `json:"value,omitempty"`
	// ExpiresAt is the time a secret.expiry records for the credential at Path.
	ExpiresAt *time.Time `json:"expires_at,omitempty"`
	// Files is the policy a policy.accept or a bundle carries: relative name to
	// file content.
	Files map[string][]byte `json:"files,omitempty"`
	// Base, on a policy.accept, is PolicyBase of the policy the change was made
	// against. The daemon refuses the accept when the policy in force is no
	// longer that one, so a change made from a stale read cannot undo another.
	// Empty accepts whatever is in force.
	Base string `json:"base,omitempty"`
	// Bundle is the signed policy a policy.import carries.
	Bundle *Bundle `json:"bundle,omitempty"`
	// Items and Nonce carry a migration; the daemon answers with a keyed hash
	// of each value stored.
	Items        []Item `json:"items,omitempty"`
	Nonce        []byte `json:"nonce,omitempty"`
	OldAuditHead string `json:"old_audit_head,omitempty"`
	// Session registers or ends an agent session.
	Session *SessionRequest `json:"session,omitempty"`

	Service  *ServiceRequest   `json:"service,omitempty"`
	Machine  *MachineRequest   `json:"machine,omitempty"`
	Approval *ApprovalDecision `json:"approval,omitempty"`

	// Limit and Since narrow an audit.events request to the last Limit events
	// (DefaultAuditEvents when zero) at or after Since.
	Limit int        `json:"limit,omitempty"`
	Since *time.Time `json:"since,omitempty"`
}

// Item is one secret in a migration.
type Item struct {
	Path  string `json:"path"`
	Value []byte `json:"value"`
	// Source is the client's source reference, never the secret value.
	Source string `json:"source,omitempty"`
	// ExpiresAt is when the credential expires, when its source recorded it.
	ExpiresAt *time.Time `json:"expires_at,omitempty"`
}

// Bundle is a signed policy: the files, who signed them and the signature.
type Bundle struct {
	Files          map[string][]byte `json:"files"`
	KeyID          string            `json:"key_id"`
	PresenceDigest string            `json:"presence_digest,omitempty"`
	Signature      []byte            `json:"signature"`
}

// SessionRequest registers an agent scope with the daemon.
type SessionRequest struct {
	ID     string `json:"id"`
	Cgroup string `json:"cgroup,omitempty"`
}

// Response is one daemon message.
type Response struct {
	OK       bool   `json:"ok"`
	Code     string `json:"code,omitempty"`
	Error    string `json:"error,omitempty"`
	ExitCode int    `json:"exit_code,omitempty"`

	Proof   *Proof            `json:"proof,omitempty"`
	Status  *Status           `json:"status,omitempty"`
	Policy  *PolicyState      `json:"policy,omitempty"`
	Bundle  *Bundle           `json:"bundle,omitempty"`
	Entries []Entry           `json:"entries,omitempty"`
	Items   []Item            `json:"items,omitempty"`
	MACs    map[string]string `json:"macs,omitempty"`
	Head    *AuditHead        `json:"head,omitempty"`
	Session *SessionInfo      `json:"session,omitempty"`

	Service   *ServiceResult  `json:"service,omitempty"`
	Machine   *MachineResult  `json:"machine,omitempty"`
	Approvals []ApprovalEntry `json:"approvals,omitempty"`

	Connection *ConnectionMeta `json:"connection,omitempty"`

	// Events answers audit.events: the caller's own events, oldest first.
	// EventsTruncated says the answer was cut to fit a frame and omits the
	// oldest events that matched.
	Events          []audit.Event `json:"events,omitempty"`
	EventsTruncated bool          `json:"events_truncated,omitempty"`
	// AuditVerify answers audit.verify.
	AuditVerify *AuditVerify `json:"audit_verify,omitempty"`

	// Skew accompanies CodeVersionSkew.
	Skew *Skew `json:"skew,omitempty"`
}

// Proof is what the daemon hands back once the human approved a request.
type Proof struct {
	ID        string `json:"id"`
	Digest    string `json:"digest"`
	Method    string `json:"method"`
	ExpiresAt int64  `json:"expires_at"`
}

// Status describes the daemon and the caller's partition.
type Status struct {
	Version         string `json:"version"`
	Mode            string `json:"mode"`
	UID             uint32 `json:"uid"`
	KeyID           string `json:"key_id"`
	KeysLocked      bool   `json:"keys_locked"`
	RotationPending bool   `json:"rotation_pending"`
	Policy          string `json:"policy"`
	Secrets         int    `json:"secrets"`
	Presence        string `json:"presence"`
}

// PolicyState is the verification state of the partition's stored policy.
type PolicyState struct {
	State        string `json:"state"`
	Detail       string `json:"detail,omitempty"`
	KeyID        string `json:"key_id,omitempty"`
	PresenceHash string `json:"presence_digest,omitempty"`
}

// Entry is the metadata of one secret.
type Entry struct {
	Path    string `json:"path"`
	Version int    `json:"version"`
}

// AuditHead is the head of the daemon's audit chain.
type AuditHead struct {
	Hash   string `json:"hash"`
	Events int64  `json:"events"`
}

// AuditVerify summarises the check of the broker's audit chain: whether it
// holds, and the line of the first failure with a fixed reason. It carries no
// event and no count of the log, which would show other users' activity.
type AuditVerify struct {
	OK           bool   `json:"ok"`
	FirstBadLine int    `json:"first_bad_line,omitempty"`
	Reason       string `json:"reason,omitempty"`
}

// AuditBusy is the answer to an audit read made too often or while another is
// running; the caller tries again later.
const AuditBusy = "the audit log is busy, try again"

// AuditChainBroken is the fixed reason an audit.verify gives for a bad line.
const AuditChainBroken = "the audit chain does not verify at this line"

// SessionInfo answers a session registration or a ticket check. PID and Start
// name the launcher process the ticket is bound to.
type SessionInfo struct {
	ID     string `json:"id,omitempty"`
	Ticket string `json:"ticket,omitempty"`
	PID    int    `json:"pid,omitempty"`
	Start  uint64 `json:"start,omitempty"`
	// Job names the job object the Windows broker created for the session. The
	// launcher assigns the harness to it before the harness runs.
	Job string `json:"job,omitempty"`
}

var (
	// ErrBadRequest wraps every decoding refusal.
	ErrBadRequest = errors.New("brokerapi: bad request")

	policyFileName = regexp.MustCompile(`^(policy\.json|policy\.d/[A-Za-z0-9._-]{1,128}\.json)$`)
	sessionID      = regexp.MustCompile(`^[A-Za-z0-9-]{8,64}$`)
)

// OpOf reads the operation of a frame without decoding the rest, and reports
// false for anything that is not a broker operation.
func OpOf(raw []byte) (Op, bool) {
	var head struct {
		Op Op `json:"op"`
	}
	if json.Unmarshal(raw, &head) != nil || !slices.Contains(allOps, head.Op) {
		return "", false
	}
	return head.Op, true
}

// Decode parses and validates one request frame.
func Decode(frame []byte) (Request, error) {
	var req Request
	dec := json.NewDecoder(bytes.NewReader(frame))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		return Request{}, fmt.Errorf("%w: %v", ErrBadRequest, err)
	}
	if dec.More() {
		return Request{}, fmt.Errorf("%w: trailing data", ErrBadRequest)
	}
	if err := req.Validate(); err != nil {
		return Request{}, fmt.Errorf("%w: %v", ErrBadRequest, err)
	}
	return req, nil
}

// Validate checks that the request has the shape its operation needs.
func (r Request) Validate() error {
	if !slices.Contains(allOps, r.Op) {
		return fmt.Errorf("unknown operation %q", r.Op)
	}
	if len(r.Proof) > 0 && (len(r.Proof) != ProofLen*2 || !isHex(r.Proof)) {
		return errors.New("malformed proof")
	}
	if len(r.Signals) > 64 || len(r.Ticket) > 512 {
		return errors.New("too many signals or an oversized ticket")
	}
	for _, s := range r.Signals {
		if len(s) > 128 {
			return errors.New("oversized signal")
		}
	}
	if (r.Limit != 0 || r.Since != nil) && r.Op != OpAuditEvents {
		return errors.New("only audit.events takes a limit or a since time")
	}
	if len(r.Answer) > 0 && r.Op != OpPresenceBegin {
		return errors.New("only presence.begin takes an answer")
	}
	if len(r.Answer) > MaxAnswer {
		return errors.New("oversized presence answer")
	}
	if r.Target != nil {
		if r.Op != OpPresenceBegin {
			return errors.New("only presence.begin takes a target")
		}
		if r.Target.Target != nil || !Privileged(r.Target.Op) || r.Target.Proof != "" {
			return errors.New("the target must be a privileged request without a proof or a target")
		}
		if err := r.Target.Validate(); err != nil {
			return fmt.Errorf("target: %w", err)
		}
	}
	switch r.Op {
	case OpApprovalList, OpApprovalDecide:
		return r.validateApproval()
	case OpAuditEvents:
		if r.Limit < 0 || r.Limit > MaxAuditEvents {
			return fmt.Errorf("audit.events takes a limit of 0 (the default of %d) to %d", DefaultAuditEvents, MaxAuditEvents)
		}
	case OpPresenceBegin:
		if r.Target == nil {
			return errors.New("presence.begin needs a target")
		}
	case OpSecretSet:
		if err := validPath(r.Path); err != nil {
			return err
		}
		if len(r.Value) > MaxValue {
			return errors.New("value too large")
		}
	case OpSecretDelete:
		return validPath(r.Path)
	case OpSecretExpiry:
		if err := validPath(r.Path); err != nil {
			return err
		}
		if r.ExpiresAt == nil || r.ExpiresAt.IsZero() {
			return errors.New("secret.expiry needs the time the credential expires")
		}
	case OpConnectionMeta:
		if err := validPath(r.Path); err != nil {
			return err
		}
		if !IsConnectionMetaPath(r.Path) {
			return errors.New("connection.meta takes a connection's metadata path: <namespace>/<category>/<provider>/meta")
		}
	case OpPolicyAccept:
		if len(r.Base) > 64 {
			return errors.New("malformed policy base")
		}
		return validFiles(r.Files)
	case OpPolicyImport:
		if r.Bundle == nil {
			return errors.New("policy.import needs a bundle")
		}
		if err := validFiles(r.Bundle.Files); err != nil {
			return err
		}
		if len(r.Bundle.Signature) > 128 || len(r.Bundle.KeyID) > 64 {
			return errors.New("malformed bundle signature")
		}
	case OpMigrateImport, OpMigrateSources:
		return r.validMigration()
	case OpSessionVerify:
		if r.Ticket == "" {
			return errors.New("session.verify needs a ticket")
		}
	case OpSessionRegister, OpSessionEnd:
		if r.Session == nil || !sessionID.MatchString(r.Session.ID) {
			return errors.New("a session id of 8 to 64 letters, digits and dashes is required")
		}
		if len(r.Session.Cgroup) > 1024 || strings.ContainsRune(r.Session.Cgroup, 0) {
			return errors.New("malformed cgroup")
		}
	case
		OpServiceEnroll, OpServiceRevoke, OpServiceList, OpServiceRelease,
		OpMachineIssue, OpMachineRevoke, OpMachineList, OpMachineListen:
		return r.validateExtra()
	}
	return nil
}

func (r Request) validMigration() error {
	if len(r.Items) > MaxItems {
		return errors.New("too many items")
	}
	if len(r.Nonce) < 16 || len(r.Nonce) > 64 {
		return errors.New("a migration needs a 16 to 64 byte nonce")
	}
	seen := map[string]bool{}
	for _, it := range r.Items {
		if r.Op == OpMigrateSources {
			if it.Source == "" || len(it.Source) > 2048 || strings.ContainsRune(it.Source, 0) {
				return errors.New("each imported item needs a source reference of at most 2048 bytes")
			}
		} else if it.Source != "" {
			return errors.New("source references require migrate.import_sources")
		}
		if err := validPath(it.Path); err != nil {
			return err
		}
		if len(it.Value) > MaxValue || seen[it.Path] {
			return errors.New("oversized or duplicate item")
		}
		seen[it.Path] = true
	}
	if len(r.OldAuditHead) > 128 || !isHex(r.OldAuditHead) {
		return errors.New("malformed audit head")
	}
	return nil
}

func validPath(p string) error {
	if p == "" || len(p) > MaxPathLen || strings.ContainsRune(p, 0) {
		return errors.New("a path of 1 to 512 bytes without NUL is required")
	}
	return nil
}

func validFiles(files map[string][]byte) error {
	if len(files) == 0 || len(files) > MaxFiles {
		return errors.New("a policy needs 1 to 256 files")
	}
	if _, ok := files["policy.json"]; !ok {
		return errors.New("the policy needs a policy.json")
	}
	for name, body := range files {
		if !policyFileName.MatchString(name) {
			return fmt.Errorf("%q is not a policy file name", name)
		}
		if len(body) > MaxFileSize {
			return fmt.Errorf("%s is too large", name)
		}
	}
	return nil
}

func isHex(s string) bool {
	_, err := hex.DecodeString(s)
	return err == nil
}

// Digest is the hex SHA-256 over everything the request would change. A
// presence proof is issued for a digest, and the daemon recomputes it from the
// request it receives, so a proof cannot be moved to another request.
func (r Request) Digest() string {
	h := sha256.New()
	field := func(b []byte) {
		var n [8]byte
		binary.BigEndian.PutUint64(n[:], uint64(len(b)))
		h.Write(n[:])
		h.Write(b)
	}
	field([]byte("keylatch/request/v1"))
	field([]byte(r.Op))
	field([]byte(r.Path))
	sum := sha256.Sum256(r.Value)
	field(sum[:])
	if r.ExpiresAt != nil {
		field([]byte("expires_at"))
		field([]byte(r.ExpiresAt.UTC().Format(time.RFC3339Nano)))
	}
	digestFiles(field, r.Files)
	if r.Base != "" {
		field([]byte("base"))
		field([]byte(r.Base))
	}
	if r.Bundle != nil {
		digestFiles(field, r.Bundle.Files)
	}
	items := slices.Clone(r.Items)
	slices.SortFunc(items, func(a, b Item) int { return strings.Compare(a.Path, b.Path) })
	for _, it := range items {
		field([]byte(it.Path))
		if r.Op == OpMigrateSources {
			field([]byte(it.Source))
		}
		s := sha256.Sum256(it.Value)
		field(s[:])
		if it.ExpiresAt != nil {
			field([]byte("expires_at"))
			field([]byte(it.ExpiresAt.UTC().Format(time.RFC3339Nano)))
		}
	}
	field(r.Nonce)
	field([]byte(r.OldAuditHead))
	r.digestExtra(field)
	return hex.EncodeToString(h.Sum(nil))
}

// PolicyBase names a set of policy files (relative name to content): the hex
// SHA-256 over the sorted names and the hashes of their contents.
func PolicyBase(files map[string][]byte) string {
	h := sha256.New()
	digestFiles(func(b []byte) {
		var n [8]byte
		binary.BigEndian.PutUint64(n[:], uint64(len(b)))
		h.Write(n[:])
		h.Write(b)
	}, files)
	return hex.EncodeToString(h.Sum(nil))
}

func digestFiles(field func([]byte), files map[string][]byte) {
	names := make([]string, 0, len(files))
	for n := range files {
		names = append(names, n)
	}
	slices.Sort(names)
	for _, n := range names {
		field([]byte(n))
		s := sha256.Sum256(files[n])
		field(s[:])
	}
}

// Describe returns the action name and the sentence the human reads when
// approving the request. The daemon builds it from the request itself, never
// from text the client supplies.
func (r Request) Describe() (action, summary string) {
	short := r.Digest()[:12]
	switch r.Op {
	case OpSecretSet:
		return "secret.set", fmt.Sprintf("Store a %d-byte secret at %q (request %s)", len(r.Value), r.Path, short)
	case OpSecretDelete:
		return "secret.delete", fmt.Sprintf("Delete the secret at %q (request %s)", r.Path, short)
	case OpSecretExpiry:
		at := ""
		if r.ExpiresAt != nil {
			at = r.ExpiresAt.UTC().Format(time.RFC3339)
		}
		return "secret.expiry", fmt.Sprintf("Record that the secret at %q expires at %s (request %s)", r.Path, at, short)
	case OpPolicyAccept:
		return "policy.change", fmt.Sprintf("Accept a policy of %d file(s) (request %s)", len(r.Files), short)
	case OpPolicyImport:
		n := 0
		if r.Bundle != nil {
			n = len(r.Bundle.Files)
		}
		return "policy.change", fmt.Sprintf("Import a policy bundle of %d file(s) from another host (request %s)", n, short)
	case OpMigrateImport:
		dated := 0
		for _, it := range r.Items {
			if it.ExpiresAt != nil {
				dated++
			}
		}
		if dated > 0 {
			return "broker.adopt", fmt.Sprintf("Move %d secret(s) from your account into the broker, %d with the date it expires (request %s)", len(r.Items), dated, short)
		}
		return "broker.adopt", fmt.Sprintf("Move %d secret(s) from your account into the broker (request %s)", len(r.Items), short)
	case OpMigrateSources:
		items := slices.Clone(r.Items)
		slices.SortFunc(items, func(a, b Item) int { return strings.Compare(a.Path, b.Path) })
		var summary strings.Builder
		fmt.Fprintf(&summary, "Import %d secret(s) into your broker partition (request %s). Sources are reported by the client; values are not displayed.", len(items), short)
		for _, item := range items {
			fmt.Fprintf(&summary, "\nSource %+q -> broker destination %+q", item.Source, item.Path)
		}
		return "migrate.import", summary.String()
	case OpMigrateExport:
		return "broker.export", fmt.Sprintf("Copy every broker secret back into your account (request %s)", short)
	case OpRotateKeys:
		return "keys.rotate", fmt.Sprintf("Rotate the broker master key (request %s)", short)
	}
	if action, summary, ok := r.describeExtra(short); ok {
		return action, summary
	}
	return string(r.Op), fmt.Sprintf("Perform %s (request %s)", r.Op, short)
}
