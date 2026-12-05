// Package adapter holds the sessions of the adapter runtime. A session names one database
// the connection's template binds, issues the token the child uses as its
// password, and serves the child's connections through a protocol adapter that
// authenticates upstream with the stored credential.
package adapter

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	b32 "encoding/base32"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/keylatch/keylatch/internal/adapter/mysql"
	"github.com/keylatch/keylatch/internal/adapter/postgres"
	"github.com/keylatch/keylatch/internal/adapter/redis"
	"github.com/keylatch/keylatch/internal/audit"
	"github.com/keylatch/keylatch/internal/placeholder"
	"github.com/keylatch/keylatch/internal/registry"
)

const (
	defaultTTL = 15 * time.Minute
	maxTTL     = 8 * time.Hour
	// defaultMaxLifetime is the ceiling of a leased session when none is set.
	defaultMaxLifetime = 7 * 24 * time.Hour
	// TokenPrefix marks a session token so a secret scanner and a person can
	// tell it from a database password.
	TokenPrefix = "klph_"
)

var (
	// ErrNotAdapter means the template declares no adapter this build serves.
	ErrNotAdapter = errors.New("adapter: the connection declares no supported protocol adapter")
	// ErrTarget means the requested database is not one the template binds.
	ErrTarget = errors.New("adapter: the target is outside the connection's adapter hosts")
)

// Config configures a Manager.
type Config struct {
	// Resolver reads the stored credential when a connection needs it.
	Resolver placeholder.Resolver
	// Audit receives one event per adapter connection. Sessions are refused
	// without it.
	Audit audit.Emitter
	// TTL bounds a session; zero selects fifteen minutes.
	TTL time.Duration
	// Lease, when set, replaces the fixed TTL: a session expires Lease after it
	// opened or was last renewed with Session.Renew, so it lives as long as
	// its run keeps renewing and ends soon after a run that vanished.
	Lease time.Duration
	// MaxLifetime is the absolute ceiling of a leased session, however often it
	// is renewed; zero selects seven days.
	MaxLifetime time.Duration
	// Upstream controls how databases are reached. The zero value dials with
	// the address guards the placeholder proxy uses.
	Upstream placeholder.Upstream
	// TLS and PlainUpstream configure the database connection; see postgres.Config.
	TLS           *tls.Config
	PlainUpstream bool
}

// OpenRequest describes a session to open.
type OpenRequest struct {
	Template registry.ConnectionTemplate
	// Target is the database, host:port; it must match the template's adapter hosts.
	Target string
	// User is the database role the adapter authenticates as.
	User string
	// Database is used when the client names none.
	Database string
	// MaxLifetime caps this session below the Manager's lifetime; zero leaves
	// the Manager's.
	MaxLifetime time.Duration
}

// Manager opens and tracks sessions.
type Manager struct {
	cfg Config

	auditKey []byte

	mu       sync.Mutex
	sessions map[string]*Session
}

// NewManager returns a Manager.
func NewManager(cfg Config) (*Manager, error) {
	if cfg.Resolver == nil {
		return nil, errors.New("adapter: no credential resolver is configured")
	}
	if cfg.Audit == nil {
		return nil, errors.New("adapter: no audit log is configured")
	}
	if cfg.TTL <= 0 {
		cfg.TTL = defaultTTL
	}
	cfg.TTL = min(cfg.TTL, maxTTL)
	if cfg.Lease > 0 {
		if cfg.MaxLifetime <= 0 {
			cfg.MaxLifetime = defaultMaxLifetime
		}
		cfg.Lease = min(cfg.Lease, cfg.MaxLifetime)
	}
	key, err := placeholder.NewAuditKey()
	if err != nil {
		return nil, err
	}
	return &Manager{cfg: cfg, auditKey: key, sessions: map[string]*Session{}}, nil
}

// Session is one child's database access.
type Session struct {
	id         string
	leaseKey   string
	auditID    string
	connection string
	kind       registry.AdapterKind
	token      string
	target     string
	user       string
	database   string
	server     interface {
		Serve(context.Context, net.Conn)
	}
	cfg Config

	ctx    context.Context
	cancel context.CancelFunc
	timer  *time.Timer
	// expires and ceiling are guarded by mu.
	expires, ceiling time.Time
	onEnd            func(*Session)

	mu     sync.Mutex
	closed bool
	conns  int
}

// Open creates a session for the template's database adapter.
func (m *Manager) Open(req OpenRequest) (*Session, error) {
	ad := req.Template.Adapter
	if ad.Kind != registry.AdapterPostgres && ad.Kind != registry.AdapterRedis && ad.Kind != registry.AdapterMySQL {
		return nil, ErrNotAdapter
	}
	target := strings.ToLower(strings.TrimSpace(req.Target))
	if target == "" {
		return nil, fmt.Errorf("%w: name the database as host:port", ErrTarget)
	}
	port, defaultUser := "5432", "postgres"
	if ad.Kind == registry.AdapterRedis {
		port, defaultUser = "6379", "default"
	}
	if ad.Kind == registry.AdapterMySQL {
		port, defaultUser = "3306", "root"
	}
	if h, p, err := net.SplitHostPort(target); err != nil || h == "" || p == "" {
		target = net.JoinHostPort(strings.Trim(target, "[]"), port)
	}
	if !matchesAny(ad.Hosts, target) {
		return nil, fmt.Errorf("%w (%s)", ErrTarget, strings.Join(ad.Hosts, ", "))
	}
	user := req.User
	if user == "" {
		user = defaultUser
	}
	id, err := randomString(16)
	if err != nil {
		return nil, err
	}
	leaseKey, err := placeholder.NewLeaseKey()
	if err != nil {
		return nil, err
	}
	tokenBody, err := randomString(20)
	if err != nil {
		return nil, err
	}

	s := &Session{
		id: id, leaseKey: leaseKey, auditID: placeholder.AuditID(m.auditKey, id), connection: req.Template.Provider, kind: ad.Kind, token: TokenPrefix + tokenBody,
		target: target, user: user, database: req.Database, cfg: m.cfg, onEnd: m.forget,
	}
	s.ctx, s.cancel = context.WithCancel(context.Background())
	initial, lifetime := placeholder.SessionSpan(m.cfg.TTL, m.cfg.Lease, m.cfg.MaxLifetime, req.MaxLifetime)
	now := time.Now()
	s.expires, s.ceiling = now.Add(initial), now.Add(lifetime)
	field := ad.Field
	password := func(ctx context.Context) ([]byte, error) {
		return m.cfg.Resolver.Resolve(ctx, s.connection, field)
	}
	switch ad.Kind {
	case registry.AdapterMySQL:
		s.server, err = mysql.New(mysql.Config{
			Token: s.token, Target: target, User: user, Database: req.Database, Password: password,
			TLS: m.cfg.TLS, PlainUpstream: m.cfg.PlainUpstream,
			Dial: m.cfg.Upstream.DialContext, Report: s.report,
		})
	case registry.AdapterRedis:
		s.server, err = redis.New(redis.Config{
			Token: s.token, Target: target, User: user, Password: password,
			TLS: m.cfg.TLS, PlainUpstream: m.cfg.PlainUpstream,
			Dial: m.cfg.Upstream.DialContext, Report: s.report,
		})
	default:
		s.server, err = postgres.New(postgres.Config{
			Token: s.token, Target: target, User: user, Database: req.Database,
			Password: password,
			TLS:      m.cfg.TLS, PlainUpstream: m.cfg.PlainUpstream,
			Dial:   m.cfg.Upstream.DialContext,
			Report: s.report,
		})
	}
	if err != nil {
		s.cancel()
		return nil, err
	}
	if err := s.emit("opened"); err != nil {
		s.cancel()
		return nil, fmt.Errorf("adapter: audit log: %w", err)
	}

	m.mu.Lock()
	m.sessions[id] = s
	m.mu.Unlock()
	s.mu.Lock()
	s.timer = time.AfterFunc(initial, s.expire)
	s.mu.Unlock()
	return s, nil
}

// Get returns an open session.
func (m *Manager) Get(id string) (*Session, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	s, ok := m.sessions[id]
	return s, ok
}

func (m *Manager) forget(s *Session) {
	m.mu.Lock()
	delete(m.sessions, s.id)
	m.mu.Unlock()
}

// Close ends every open session.
func (m *Manager) Close() {
	m.mu.Lock()
	open := make([]*Session, 0, len(m.sessions))
	for _, s := range m.sessions {
		open = append(open, s)
	}
	m.mu.Unlock()
	for _, s := range open {
		s.Close("daemon stopping")
	}
}

// ID names the session on the control socket.
func (s *Session) ID() string { return s.id }

// Connection is the connection the session serves.
func (s *Session) Connection() string { return s.connection }

// Token is the password the child presents. It is worth nothing elsewhere.
func (s *Session) Token() string { return s.token }

// User is the database role the adapter authenticates as; it is not a secret.
func (s *Session) User() string { return s.user }

// Target is the database, host:port.
func (s *Session) Target() string { return s.target }

// Kind is the adapter protocol.
func (s *Session) Kind() registry.AdapterKind { return s.kind }

// TTL is the time the session has left.
func (s *Session) TTL() time.Duration {
	s.mu.Lock()
	defer s.mu.Unlock()
	return time.Until(s.expires)
}

// Lease is how long the session lives without a renewal; zero for a session
// with a fixed lifetime.
func (s *Session) Lease() time.Duration { return s.cfg.Lease }

// LeaseKey is the secret a client presents to renew the session. The child
// never holds it.
func (s *Session) LeaseKey() string { return s.leaseKey }

// Renew extends a leased session to a full lease from now, never past its
// ceiling. It reports whether the session is still live; a closed or expired
// session is not revived. A session with a fixed lifetime is left as it is.
func (s *Session) Renew() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	if s.closed || now.After(s.expires) {
		return false
	}
	if s.cfg.Lease <= 0 {
		return true
	}
	next := now.Add(s.cfg.Lease)
	if next.After(s.ceiling) {
		next = s.ceiling
	}
	if next.After(s.expires) {
		s.expires = next
		if s.timer != nil {
			s.timer.Reset(time.Until(next))
		}
	}
	return true
}

// expire ends the session when its expiry has passed; a renewal that raced
// the timer re-arms it instead.
func (s *Session) expire() {
	s.mu.Lock()
	if left := time.Until(s.expires); left > 0 && !s.closed {
		s.timer.Reset(left)
		s.mu.Unlock()
		return
	}
	s.mu.Unlock()
	s.Close("expired")
}

// Serve handles one client connection until it ends or the session closes.
func (s *Session) Serve(conn net.Conn) {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		_ = conn.Close()
		return
	}
	s.mu.Unlock()
	// The database credential is handed to a connection only while the audit
	// log can record it, not only when the session was opened.
	if err := audit.Ready(s.cfg.Audit); err != nil {
		slog.Error("adapter session refused a connection: the audit log is not available", "error", err)
		_ = conn.Close()
		return
	}
	s.mu.Lock()
	s.conns++
	s.mu.Unlock()
	s.server.Serve(s.ctx, conn)
}

// Close revokes the session: its token stops working and its connections end.
func (s *Session) Close(reason string) {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return
	}
	s.closed = true
	timer, conns := s.timer, s.conns
	s.mu.Unlock()
	if timer != nil {
		timer.Stop()
	}
	s.cancel()
	if s.onEnd != nil {
		s.onEnd(s)
	}
	_ = s.emitExtra(reason, map[string]any{"connections": conns})
}

// report records an event for a connection that was refused or has ended; a
// failure is logged and the next connection is refused by Serve.
func (s *Session) report(reason string) {
	if err := s.emit(reason); err != nil {
		slog.Error("adapter session could not record an event in the audit log", "reason", reason, "error", err)
	}
}

func (s *Session) emit(reason string) error { return s.emitExtra(reason, nil) }

func (s *Session) emitExtra(reason string, extra map[string]any) error {
	ev := audit.Event{Action: audit.ActionAdapterConnection, Outcome: audit.OutcomeOK, Timestamp: time.Now().UTC(), Extra: map[string]any{
		"provider": s.connection, "adapter": string(s.kind), "host": s.target, "reason": reason, "session_id_hmac": s.auditID,
	}}
	for k, v := range extra {
		ev.Extra[k] = v
	}
	if reason == postgres.ReasonBadToken || reason == postgres.ReasonRefused || reason == postgres.ReasonUpstreamFailed {
		ev.Outcome = audit.OutcomeDenied
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return s.cfg.Audit.Emit(ctx, ev)
}

func matchesAny(patterns []string, authority string) bool {
	for _, p := range patterns {
		if registry.MatchAuthority(p, authority) {
			return true
		}
	}
	return false
}

func randomString(n int) (string, error) {
	raw := make([]byte, n)
	if _, err := rand.Read(raw); err != nil {
		return "", fmt.Errorf("adapter: random source: %w", err)
	}
	return strings.ToLower(b32.StdEncoding.WithPadding(b32.NoPadding).EncodeToString(raw)), nil
}
