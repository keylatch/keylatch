package placeholder

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/keylatch/keylatch/internal/audit"
	"github.com/keylatch/keylatch/internal/canary"
	"github.com/keylatch/keylatch/internal/redactor"
	"github.com/keylatch/keylatch/internal/registry"
)

// OpenRequest describes a session to open.
type OpenRequest struct {
	Template registry.ConnectionTemplate
	// UpstreamProxy is the proxy the caller's own environment names. The
	// session sends its upstream connections through it, so the host sandbox's
	// network policy stays authoritative for where traffic may go.
	UpstreamProxy string
	// Credential supplies the session's values instead of the Manager's
	// Resolver, for fields Keylatch produces at use time. The session closes it
	// when it ends.
	Credential Credential
	// Decoys replaces the session's own canary set, so a run's decoy trips the session too.
	Decoys *canary.Set
	// OnCanary is told of a decoy trip after the session is suspended, and then owns its audit event.
	OnCanary func(host, where string)
	// Fields limits the session to these secret fields; empty means every non-opt-in slot field.
	Fields []string
	// RequirePlaceholder refuses every request that does not carry the placeholder in a bound slot.
	RequirePlaceholder bool
	// Observe is told once per request from the handling goroutine, so it must be concurrency-safe.
	Observe func(Observation)
	// MaxLifetime caps this session below the Manager's lifetime, for a policy
	// whose decision limits how long anything issued for the run may last; zero
	// leaves the Manager's.
	MaxLifetime time.Duration
}

// Observation describes one request or tunnel setup the session handled.
type Observation struct {
	Host string
	// Authority is host:port of the tunnel the request arrived in; empty before one exists.
	Authority string
	// Substituted is true when a credential was swapped into the request.
	Substituted bool
	// Status is the status the client received; zero when refused before an HTTP answer.
	Status int
	// Outcome is one of the Outcome constants.
	Outcome string
	// Reason says why a refusal happened, for example not_bound or sni_mismatch.
	Reason string
}

// Observation outcomes.
const (
	OutcomeForwarded     = "forwarded"
	OutcomeRefused       = "refused"
	OutcomeMisuse        = "misuse"
	OutcomeCanary        = "canary"
	OutcomeExhausted     = "exhausted"
	OutcomeExpired       = "expired"
	OutcomeUpstreamError = "upstream_error"
)

// Credential supplies and later wipes the values of one session.
type Credential interface {
	// Value returns a fresh copy of the field's current value; the caller wipes it.
	Value(ctx context.Context, field string) ([]byte, error)
	Close()
}

// entry is one placeholder and what it is bound to.
type entry struct {
	field   string
	value   string
	maxUses int
	uses    int
}

// Session is one child's placeholders, CA and proxy.
type Session struct {
	id                 string
	leaseKey           string
	auditID            string
	connection         string
	template           registry.ConnectionTemplate
	binding            registry.Binding
	cfg                Config
	credential         Credential
	ca                 *sessionCA
	entries            []*entry
	finder             *finder
	transport          *http.Transport
	chain              *url.URL
	expires            time.Time // guarded by mu
	ceiling            time.Time // latest expiry a renewal may reach
	timer              *time.Timer
	onClose            func(*Session)
	shared             *atomic.Int64
	requirePlaceholder bool
	// decoys are the session's canary values. Seeing one in a request means
	// the child sent a credential it was never given.
	decoys   canary.Set
	decoyed  *redactor.Matcher
	onCanary func(host, where string)
	observe  func(Observation)

	mu        sync.Mutex
	conns     map[net.Conn]struct{}
	redirects map[string]time.Time
	announced map[string]bool
	subs      int
	suspended bool
	closed    bool
}

// Manager opens and tracks sessions.
type Manager struct {
	cfg Config
	// subs counts substituting requests of every session, for MaxSubstitutions.
	subs     atomic.Int64
	auditKey []byte

	mu       sync.Mutex
	sessions map[string]*Session
}

// NewManager returns a Manager. It fails when the configuration lacks a
// credential resolver or an audit log.
func NewManager(cfg Config) (*Manager, error) {
	if cfg.Resolver == nil {
		return nil, errNoResolver
	}
	if cfg.Audit == nil {
		return nil, errNoAudit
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
	if cfg.MaxUses <= 0 {
		cfg.MaxUses = defaultMaxUses
	}
	key, err := NewAuditKey()
	if err != nil {
		return nil, err
	}
	return &Manager{cfg: cfg, auditKey: key, sessions: map[string]*Session{}}, nil
}

// Open creates a session for the template's bindings.
func (m *Manager) Open(req OpenRequest) (*Session, error) {
	b, ok := req.Template.Binding()
	if !ok || len(b.Slots) == 0 {
		return nil, ErrNoBinding
	}
	chain, err := parseChain(req.UpstreamProxy)
	if err != nil {
		return nil, err
	}
	id, err := randomID()
	if err != nil {
		return nil, err
	}
	leaseKey, err := NewLeaseKey()
	if err != nil {
		return nil, err
	}

	for _, f := range req.Fields {
		if !slices.ContainsFunc(b.Slots, func(s registry.Slot) bool { return s.Field == f }) {
			return nil, fmt.Errorf("%w: %q", ErrUnknownField, f)
		}
	}
	var entries []*entry
	var hosts []string
	for _, slot := range b.Slots {
		if len(req.Fields) > 0 && !slices.Contains(req.Fields, slot.Field) || len(req.Fields) == 0 && b.OptIn(slot.Field) {
			continue
		}
		hosts = append(hosts, slot.Hosts...)
		if slices.ContainsFunc(entries, func(e *entry) bool { return e.field == slot.Field }) {
			continue
		}
		v, err := newValue(b.ShapeFor(slot.Field))
		if err != nil {
			return nil, err
		}
		entries = append(entries, &entry{field: slot.Field, value: v, maxUses: m.cfg.MaxUses})
	}
	if len(entries) == 0 {
		return nil, ErrNoBinding
	}
	initial, lifetime := SessionSpan(m.cfg.TTL, m.cfg.Lease, m.cfg.MaxLifetime, req.MaxLifetime)
	auditID := AuditID(m.auditKey, id)
	ca, err := newSessionCA(auditID, hosts, lifetime)
	if err != nil {
		return nil, err
	}
	values := make([]string, len(entries))
	for i, e := range entries {
		values[i] = e.value
	}

	var decoys canary.Set
	if req.Decoys != nil {
		decoys = *req.Decoys
	} else if decoys, err = canary.NewSet(req.Template.Provider); err != nil {
		return nil, err
	}

	s := &Session{
		decoys:             decoys,
		onCanary:           req.OnCanary,
		observe:            req.Observe,
		decoyed:            redactor.NewMatcher(stringsToBytes(decoys.Values)...),
		id:                 id,
		leaseKey:           leaseKey,
		auditID:            auditID,
		connection:         req.Template.Provider,
		template:           req.Template,
		binding:            b,
		cfg:                m.cfg,
		credential:         req.Credential,
		ca:                 ca,
		entries:            entries,
		finder:             newFinder(values),
		transport:          m.cfg.Upstream.transport(chain),
		chain:              chain,
		expires:            time.Now().Add(initial),
		ceiling:            time.Now().Add(lifetime),
		conns:              map[net.Conn]struct{}{},
		redirects:          map[string]time.Time{},
		announced:          map[string]bool{},
		onClose:            m.forget,
		shared:             &m.subs,
		requirePlaceholder: req.RequirePlaceholder,
	}
	if err := s.emit(audit.Event{Action: audit.ActionProxySession, Outcome: audit.OutcomeOK, Extra: map[string]any{
		"provider": s.connection, "reason": "opened", "hosts": len(hosts), "session_id_hmac": s.auditID,
	}}); err != nil {
		return nil, fmt.Errorf("placeholder: audit log: %w", err)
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
		s.Close("daemon_stopped")
	}
}

// CloseIdle drops the session's idle upstream connections, for a caller whose destination policy changed.
func (s *Session) CloseIdle() { s.transport.CloseIdleConnections() }

// Connection is the provider the session substitutes credentials for.
func (s *Session) Connection() string { return s.connection }

// ID identifies the session on the control socket.
func (s *Session) ID() string { return s.id }

// CAPEM is the session CA certificate a child must trust.
func (s *Session) CAPEM() []byte { return s.ca.pem }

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
// ceiling, and starts the per-placeholder use count again. It reports whether
// the session is still live; a closed, suspended or expired session is not
// revived. A session with a fixed lifetime is left as it is.
func (s *Session) Renew() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	if s.closed || s.suspended || now.After(s.expires) {
		return false
	}
	if s.cfg.Lease <= 0 {
		return true
	}
	for _, e := range s.entries {
		e.uses = 0
	}
	if next := minTime(now.Add(s.cfg.Lease), s.ceiling); next.After(s.expires) {
		s.expires = next
		if s.timer != nil {
			s.timer.Reset(time.Until(next))
		}
	}
	return true
}

func minTime(a, b time.Time) time.Time {
	if b.Before(a) {
		return b
	}
	return a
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

// Placeholders maps each bound secret field to the placeholder the child holds.
func (s *Session) Placeholders() map[string]string {
	out := make(map[string]string, len(s.entries))
	for _, e := range s.entries {
		out[e.field] = e.value
	}
	return out
}

// Canaries maps the environment variable that holds the session's decoy to
// its value. The child gets it next to its placeholders; the proxy suspends the
// session when the value, in any common encoding, appears in a request.
func (s *Session) Canaries() map[string]string { return s.decoys.Env }

// canaryWindow is the longest span a decoy can take once encoded, so a scan
// that keeps this many trailing bytes sees one split across two reads.
func (s *Session) canaryWindow() int {
	longest := 0
	for _, v := range s.decoys.Values {
		longest = max(longest, len(v))
	}
	return longest * 4
}

func stringsToBytes(in []string) [][]byte {
	out := make([][]byte, len(in))
	for i, v := range in {
		out[i] = []byte(v)
	}
	return out
}

// Suspended reports whether a misuse suspended the session.
func (s *Session) Suspended() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.suspended
}

// Close revokes the session: its placeholders stop working, its connections
// close and its CA key is dropped.
func (s *Session) Close(reason string) {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return
	}
	s.closed = true
	subs := s.subs
	conns := s.conns
	s.conns = map[net.Conn]struct{}{}
	timer := s.timer
	s.mu.Unlock()

	if timer != nil {
		timer.Stop()
	}
	for c := range conns {
		_ = c.Close()
	}
	s.transport.CloseIdleConnections()
	s.ca.wipe()
	if s.credential != nil {
		s.credential.Close()
	}
	if s.onClose != nil {
		s.onClose(s)
	}
	s.record(audit.Event{Action: audit.ActionProxySession, Outcome: audit.OutcomeOK, Extra: map[string]any{
		"provider": s.connection, "reason": reason, "substitutions": subs, "session_id_hmac": s.auditID,
	}})
}

func (s *Session) note(o Observation) {
	if s.observe == nil {
		return
	}
	if !s.decoyed.Empty() {
		o.Host = string(s.decoyed.Redact([]byte(o.Host))) // a decoy may be the host name itself
	}
	s.observe(o)
}

// record writes an event for something that was refused or has already
// happened. A failure is logged and the next substitution is refused, because
// announce checks the log first.
func (s *Session) record(ev audit.Event) {
	if err := s.emit(ev); err != nil {
		slog.Error("placeholder session could not record an event in the audit log", "action", string(ev.Action), "error", err)
	}
}

func (s *Session) emit(ev audit.Event) error {
	ev.Timestamp = time.Now().UTC()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return s.cfg.Audit.Emit(ctx, ev)
}

func (s *Session) track(c net.Conn) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || s.suspended {
		return false
	}
	s.conns[c] = struct{}{}
	return true
}

func (s *Session) untrack(c net.Conn) {
	s.mu.Lock()
	delete(s.conns, c)
	s.mu.Unlock()
}

var (
	errExpired   = errors.New("placeholder expired")
	errExhausted = errors.New("placeholder use limit reached")
)

// consume counts one request against each placeholder it substitutes.
func (s *Session) consume(es []*entry) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if time.Now().After(s.expires) {
		return errExpired
	}
	for _, e := range es {
		if e.maxUses > 0 && e.uses >= e.maxUses {
			return errExhausted
		}
	}
	if s.cfg.MaxSubstitutions > 0 && s.shared.Add(1) > int64(s.cfg.MaxSubstitutions) {
		s.shared.Add(-1)
		return errExhausted
	}
	for _, e := range es {
		e.uses++
	}
	s.subs++
	return nil
}
