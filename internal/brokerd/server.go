package brokerd

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/keylatch/keylatch/internal/audit"
	"github.com/keylatch/keylatch/internal/backend/brokerstore"
	"github.com/keylatch/keylatch/internal/brokerd/keys"
	"github.com/keylatch/keylatch/internal/callerkind"
	"github.com/keylatch/keylatch/internal/control"
	"github.com/keylatch/keylatch/internal/exitcode"
	"github.com/keylatch/keylatch/internal/gateway"
	"github.com/keylatch/keylatch/internal/placeholder"
	"github.com/keylatch/keylatch/internal/policy/enforce"
	"github.com/keylatch/keylatch/internal/runner"
)

// Default bounds on which accounts may use the broker.
const (
	DefaultMinUID = 1000
	DefaultMaxUID = 60000
)

// Config configures a Server.
type Config struct {
	Version string
	// StateRoot holds one partition per user under users/<uid>/ (default
	// /var/lib/keylatch).
	StateRoot string
	// Binary is the keylatch executable the daemon runs for served verbs.
	Binary string
	Keys   *keys.Hierarchy
	// Audit receives every decision. Nil refuses to serve: the daemon does not
	// act without an audit trail.
	Audit audit.Emitter
	// AuditHead reports the audit chain head.
	AuditHead func() audit.Head
	// AuditScan returns the log's events at or after since, oldest first, and
	// AuditVerify checks its chain. Nil leaves audit.events and audit.verify
	// unavailable.
	AuditScan   func(since time.Time) ([]audit.Event, error)
	AuditVerify func() (audit.ChainReport, error)
	// Presence verifies human presence; nil means privileged requests are refused.
	Presence PresenceMethod
	// Identify pins the peer; nil uses the platform's kernel facility (pidfd and
	// SO_PEERCRED, LOCAL_PEERTOKEN, or the named pipe client token).
	Identify func(control.Conn) (*Identity, error)
	// Allow decides which users may use the broker; nil admits UIDs from
	// DefaultMinUID up to DefaultMaxUID.
	Allow func(uid uint32) bool
	// Home returns the home directory of uid's account, the one a contained run
	// of that user keeps out of the sandbox. Nil, or an error, leaves the
	// contained runtime unavailable for the partition.
	Home func(uid uint32) (string, error)
	// Gateway starts the gateway listener of a partition and returns its
	// loopback address. Nil leaves the gateway runtime unavailable.
	Gateway func(ctx context.Context, p GatewayPartition) (addr string, err error)
	Now     func() time.Time
	// Units inspects service units for enrollment and release; nil asks systemctl.
	Units UnitInspector
	// ProcExeSHA256 returns the SHA-256 of the program a process is running, read
	// from the process's own executable; nil reads /proc/<pid>/exe (Linux).
	ProcExeSHA256 func(pid int) (string, error)
	// CallAction performs a provider action for a machine; nil uses
	// runner.ExecuteAction.
	CallAction func(ctx context.Context, baseURL, provider, action string, params map[string]string, creds string) (*runner.ActionResult, error)
	// MachineListen binds the machine listener; nil uses net.Listen.
	MachineListen func(network, addr string) (net.Listener, error)
}

// GatewayPartition is what the gateway needs to serve one partition.
type GatewayPartition struct {
	UID       uint32
	ConfigDir string
	Store     *brokerstore.Store
	Env       func(string) string
	// TokenKey returns the key this partition's session tokens are authenticated with.
	TokenKey func() ([]byte, error)
	// Audit records the partition's events with its user's uid; nil records nothing.
	Audit gateway.AuditSink
}

// Server is the system broker.
type Server struct {
	cfg      Config
	proofs   *Proofs
	presence *Presence
	sessions *Sessions
	callers  *callerkind.Classifier
	// sessionExt lets the platform serve session operations; see bindSessions.
	sessionExt func(control.Extension) control.Extension

	mu    sync.Mutex
	parts map[uint32]*partition

	denials denyLimiter
	// audits bounds audit reads.
	audits auditThrottle
	// serviceConns counts the service-only connections being served.
	serviceConns connSlots

	// upstream and dbTLS are test seams for the swap proxy and the database
	// adapters; production leaves them zero (guarded dial, system roots).
	upstream placeholder.Upstream
	dbTLS    *tls.Config

	svcOnce sync.Once
	svc     *serviceStore

	machOnce       sync.Once
	mach           *machineStore
	machines       machineManager
	retirementWake chan struct{}
}

type partition struct {
	uid    uint32
	dir    string
	env    func(string) string
	store  *brokerstore.Store
	policy *PolicyStore
	// audit records events with the partition user's uid.
	audit      audit.Emitter
	ctl        *control.Server
	sessions   *partitionSessions
	approvalMu sync.Mutex

	// sourceStore stands in for store in the release and service paths; tests use it to
	// count reads.
	sourceStore secretStore
}

// New returns a Server. It refuses a configuration that could serve without an
// audit log, keys or a state directory.
func New(cfg Config) (*Server, error) {
	switch {
	case cfg.Keys == nil:
		return nil, errors.New("brokerd: a key hierarchy is required")
	case cfg.Audit == nil:
		return nil, errors.New("brokerd: an audit log is required; the daemon does not act without one")
	case cfg.StateRoot == "":
		return nil, errors.New("brokerd: a state directory is required")
	}
	cfg.Audit = daemonAudit{cfg.Audit}
	if cfg.Identify == nil {
		cfg.Identify = Identify
	}
	if cfg.Allow == nil {
		cfg.Allow = func(uid uint32) bool { return uid >= DefaultMinUID && uid <= DefaultMaxUID }
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	ticketKey, err := cfg.Keys.TokenKey()
	if err != nil {
		return nil, fmt.Errorf("brokerd: %w", err)
	}
	proofs := NewProofs(cfg.Now)
	sessions := NewSessions(ticketKey, cfg.Now)
	sessionExt := bindSessions(&cfg, sessions)
	s := &Server{
		cfg:            cfg,
		proofs:         proofs,
		sessions:       sessions,
		sessionExt:     sessionExt,
		presence:       &Presence{Method: cfg.Presence, Proofs: proofs, Audit: cfg.Audit},
		callers:        &callerkind.Classifier{NoHuman: true, AgentScope: sessions.InAgentScope, AgentPeer: sessions.AgentPeer},
		parts:          map[uint32]*partition{},
		retirementWake: make(chan struct{}, 1),
	}
	if cfg.Presence == nil {
		s.presence.Method = nil
	}
	return s, nil
}

// Sessions exposes the agent scope table.
func (s *Server) Sessions() *Sessions { return s.sessions }

// Listener accepts client connections: a Unix socket listener (see
// UnixListener) or the Windows named pipe listener.
type Listener interface {
	Accept() (control.Conn, error)
	Close() error
}

type unixListener struct{ *net.UnixListener }

func (l unixListener) Accept() (control.Conn, error) { return l.AcceptUnix() }

// UnixListener serves a *net.UnixListener as a Listener.
func UnixListener(l *net.UnixListener) Listener { return unixListener{l} }

// Serve accepts connections until ctx is done.
func (s *Server) Serve(ctx context.Context, ln Listener) error {
	ctx, cancel := context.WithCancel(ctx)
	backgroundDone := make(chan struct{})
	go func() {
		defer close(backgroundDone)
		if s.sessions.background != nil {
			s.sessions.background(ctx)
		}
	}()
	s.StartMachineListener(ctx)
	go func() {
		<-ctx.Done()
		_ = ln.Close()
	}()
	var wg sync.WaitGroup
	defer func() { cancel(); wg.Wait(); <-backgroundDone; s.closeSessions() }()
	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			// The client reads the reply before the connection closes: on a
			// Windows pipe a bare Close discards unread data.
			defer func() { endReply(conn); _ = conn.Close() }()
			s.handle(ctx, conn)
		}()
	}
}

// endReply ends a connection once its client can have read the reply: a
// Windows pipe waits for the client to close its end, a socket half-closes.
func endReply(conn net.Conn) {
	switch c := conn.(type) {
	case interface{ CloseWhenRead() error }:
		_ = c.CloseWhenRead()
	case interface{ CloseWrite() error }:
		_ = c.CloseWrite()
	}
}

func refuse(conn net.Conn, code string, exit int, msg string) {
	b, _ := json.Marshal(control.Response{Code: code, ExitCode: exit, Error: msg})
	_, _ = conn.Write(append(b, '\n'))
}

func (s *Server) handle(ctx context.Context, conn control.Conn) {
	// The request is served from serve, which replays what identification
	// needed to read first; the peer is identified on conn itself.
	serve, err := primeConn(conn)
	if err != nil {
		return
	}
	id, err := s.cfg.Identify(conn)
	if err != nil {
		refuse(serve, control.CodeRefused, exitcode.SecurityBlock, "the daemon could not identify the calling process: "+err.Error())
		return
	}
	defer id.Close()
	if id.ServiceOnly || !s.cfg.Allow(id.UID) {
		s.serveServiceOnly(ctx, serve, id)
		return
	}
	p, err := s.partition(ctx, id.UID)
	if err != nil {
		slog.Error("partition unavailable", "uid", id.UID, "error", err)
		refuse(serve, control.CodeUnavailable, exitcode.OperationFailed, "the user's partition is unavailable")
		return
	}
	p.ctl.ServeConn(ctx, serve, id.Peer())
}

// PartitionDir returns the directory holding uid's state.
func (s *Server) PartitionDir(uid uint32) string {
	return filepath.Join(s.cfg.StateRoot, "users", uidString(uid))
}

type partEnv struct {
	mu   sync.RWMutex
	vals map[string]string
}

func (e *partEnv) lookup(k string) string {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.vals[k]
}

func (e *partEnv) set(k, v string) {
	e.mu.Lock()
	e.vals[k] = v
	e.mu.Unlock()
}

// partition returns uid's partition, creating its directories and its control
// server on first use. A user's server sees only that user's directory.
func (s *Server) partition(ctx context.Context, uid uint32) (*partition, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if p, ok := s.parts[uid]; ok {
		return p, nil
	}
	dir := s.PartitionDir(uid)
	cfgDir, storeDir := filepath.Join(dir, "config"), filepath.Join(dir, "store")
	for _, d := range []string{cfgDir, storeDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			return nil, err
		}
	}
	store, err := brokerstore.Open(storeDir, uidString(uid), s.cfg.Keys)
	if err != nil {
		return nil, err
	}
	env := &partEnv{vals: map[string]string{"KEYLATCH_CONFIG_DIR": cfgDir}}
	childEnv := []string{"KEYLATCH_CONFIG_DIR=" + cfgDir}
	tokenKey := func() ([]byte, error) { return s.cfg.Keys.TokenKeyFor(uidString(uid)) }
	aud := s.auditFor(uid)
	sink, _ := aud.(gateway.AuditSink)
	if s.cfg.Gateway != nil {
		addr, err := s.cfg.Gateway(ctx, GatewayPartition{UID: uid, ConfigDir: cfgDir, Store: store, Env: env.lookup, TokenKey: tokenKey, Audit: sink})
		if err != nil {
			slog.Warn("gateway unavailable for partition", "uid", uid, "error", err)
		} else {
			env.set("KEYLATCH_GATEWAY_ADDR", addr)
			childEnv = append(childEnv, "KEYLATCH_GATEWAY_ADDR="+addr)
		}
	}
	pol := &PolicyStore{Dir: cfgDir, Keys: s.cfg.Keys, Audit: aud, Now: s.cfg.Now}
	p := &partition{uid: uid, dir: dir, env: env.lookup, store: store, policy: pol, audit: aud}
	p.sessions = s.newPartitionSessions(uid, store, aud)
	ctlCfg := control.Config{
		Env:        env.lookup,
		Binary:     s.cfg.Binary,
		Audit:      aud,
		Callers:    s.callers,
		SigningKey: tokenKey,
		ChildEnv:   childEnv,
		ChildStore: store,
		Decide:     enforce.New(env.lookup).Decide,
		Gate:       pol.Gate,
		Ticket:     s.sessions.VerifyTicket,
		Extension:  s.sessionExt(&admin{s: s, p: p}),
		Approve:    s.approver(p),
	}
	p.sessions.apply(&ctlCfg, store)
	p.ctl = control.NewServer(ctlCfg)
	s.parts[uid] = p
	return p, nil
}

// closeSessions ends every partition's placeholder and adapter sessions.
func (s *Server) closeSessions() {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, p := range s.parts {
		p.sessions.close()
	}
}

// partitions lists the users that have a partition on disk.
func (s *Server) partitions() ([]uint32, error) {
	entries, err := os.ReadDir(filepath.Join(s.cfg.StateRoot, "users"))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []uint32
	for _, e := range entries {
		var uid uint32
		if _, err := fmt.Sscanf(e.Name(), "%d", &uid); err == nil && e.IsDir() {
			out = append(out, uid)
		}
	}
	return out, nil
}

// rewrapAll moves every partition's data keys from the old master key to the
// staged one.
func (s *Server) rewrapAll(oldKEK, newKEK keys.KEKFunc, newKID string) error {
	uids, err := s.partitions()
	if err != nil {
		return err
	}
	for _, uid := range uids {
		st, err := brokerstore.Open(filepath.Join(s.PartitionDir(uid), "store"), uidString(uid), s.cfg.Keys)
		if err != nil {
			return err
		}
		name := uidString(uid)
		if _, err := st.Rewrap(oldKEK(name), newKEK(name), newKID); err != nil {
			return fmt.Errorf("partition %d: %w", uid, err)
		}
	}
	return nil
}

// ResumeRotation finishes a master key rotation that was staged but not
// committed before the daemon stopped.
func (s *Server) ResumeRotation() error {
	return s.cfg.Keys.Resume(s.rewrapAll)
}
