package session

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/keylatch/keylatch/internal/audit"
	"github.com/keylatch/keylatch/internal/canary"
	"github.com/keylatch/keylatch/internal/egress"
	"github.com/keylatch/keylatch/internal/placeholder"
	"github.com/keylatch/keylatch/internal/redactor"
	"github.com/keylatch/keylatch/internal/registry"
)

// ErrUnsupported is returned where the session server cannot run.
var ErrUnsupported = errors.New("egress serve needs Linux or macOS")

const (
	// maxRequestLine bounds the first line read to route a connection.
	maxRequestLine = 8 << 10
	// maxConns bounds the connections served at once.
	maxConns = 4096
	// overflowAuditBudget is how many (host, reason) pairs are audited after the denied table is full.
	overflowAuditBudget = 256
	// suspendGrace lets the refusal that ended the session reach the client first.
	suspendGrace = 300 * time.Millisecond
	// drainTimeout bounds how long Serve waits for handlers after the session ended.
	drainTimeout = 5 * time.Second
)

// Options configures a Server.
type Options struct {
	// Policy is a policy as LoadPolicy returned it.
	Policy Policy
	// Listen and Control are the unix socket paths of the job and of the supervisor.
	Listen, Control string
	// Audit receives every decision; the session refuses to start without it.
	Audit audit.Emitter
	// Lookup resolves provider templates; nil uses the registry.
	Lookup TemplateLookup

	// The fields below let tests stand local servers in for provider hosts; a policy file cannot set them.
	Resolver      egress.Resolver
	Dial          func(ctx context.Context, network, addr string) (net.Conn, error)
	UpstreamRoots *x509.CertPool
	AllowPrivate  []string
	// TTL replaces the policy's lifetime.
	TTL time.Duration
}

type providerSession struct {
	provider string
	sess     *placeholder.Session
	// env maps the variable the job reads to the placeholder it holds.
	env map[string]string
	// hosts are the host patterns the session substitutes toward.
	hosts []string
}

// Server is one job's egress session.
type Server struct {
	opts      Options
	id        string
	ttl       time.Duration
	maxSubs   int
	proxy     *egress.Proxy
	mgr       *placeholder.Manager
	sessions  []providerSession
	decoys    *canary.Set
	decoyed   *redactor.Matcher
	scrubbed  *redactor.Matcher
	ln, ctl   net.Listener
	lnPath    string
	ctlPath   string
	sockets   map[string]os.FileInfo
	openedAt  time.Time
	expiresAt time.Time
	timer     *time.Timer
	sem       chan struct{}

	policyMu sync.Mutex // serialises allowlist switches

	mu            sync.Mutex
	state         string
	closeReason   string
	closedAt      time.Time
	suspending    bool
	version       int
	allow         []string
	conns         map[*trackedConn]struct{}
	hosts         map[string]*hostStat
	denied        map[deniedKey]*deniedStat
	overflowSeen  map[deniedKey]struct{}
	deniedLost    int64
	changes       []PolicyChange
	truncated     bool
	ctlConns      map[net.Conn]struct{}
	finishOnce    sync.Once
	capOnce       sync.Once
	suspendOnce   sync.Once
	done          chan struct{}
	wg            sync.WaitGroup
	inflight      atomic.Int64
	connections   atomic.Int64
	allowed       atomic.Int64
	deniedTotal   atomic.Int64
	intercepted   atomic.Int64
	tunnels       atomic.Int64
	requests      atomic.Int64
	substitutions atomic.Int64
	bytesIn       atomic.Int64
	bytesOut      atomic.Int64
	closedBy      atomic.Int64
	capReached    atomic.Bool
}

type noResolver struct{}

func (noResolver) Resolve(context.Context, string, string) ([]byte, error) {
	return nil, errors.New("session: credentials come from files only")
}

// New validates the policy, opens the placeholder sessions and binds both sockets.
func New(opts Options) (*Server, error) {
	if opts.Audit == nil {
		return nil, errors.New("session: an audit log is required")
	}
	if err := audit.Ready(opts.Audit); err != nil {
		return nil, fmt.Errorf("session: audit log: %w", err)
	}
	if opts.Listen == "" || opts.Control == "" {
		return nil, errors.New("session: both a listen and a control socket are required")
	}
	if filepath.Clean(opts.Listen) == filepath.Clean(opts.Control) {
		return nil, errors.New("session: the listen and control sockets must differ")
	}
	pol := opts.Policy
	pol.Credentials = slices.Clone(pol.Credentials)
	for i := range pol.Credentials {
		pol.Credentials[i].Fields = maps.Clone(pol.Credentials[i].Fields)
	}
	lookup := opts.Lookup
	if lookup == nil {
		lookup = registry.Get
	}
	override := opts.TTL
	if override > 0 {
		pol.TTL = 0
	}
	if err := pol.Validate(LoadOptions{Lookup: lookup}); err != nil {
		return nil, fmt.Errorf("session: %w", err)
	}
	if override > 0 {
		if override > MaxTTL {
			return nil, fmt.Errorf("session: ttl must not exceed %s", MaxTTL)
		}
		pol.TTL = override
	}
	id, err := randomID()
	if err != nil {
		return nil, err
	}
	s := &Server{
		opts: opts, id: id, ttl: pol.TTL, maxSubs: pol.MaxSubstitutions,
		state: StateOpen, version: 1, allow: slices.Clone(pol.Allow),
		conns: map[*trackedConn]struct{}{}, hosts: map[string]*hostStat{},
		denied: map[deniedKey]*deniedStat{}, overflowSeen: map[deniedKey]struct{}{}, ctlConns: map[net.Conn]struct{}{},
		done: make(chan struct{}), sem: make(chan struct{}, maxConns),
		changes: []PolicyChange{},
	}

	if len(pol.Credentials) > 0 {
		set, err := canary.NewSet(pol.Credentials[0].Provider)
		if err != nil {
			return nil, err
		}
		s.decoys = &set
		s.decoyed = redactor.NewMatcher(toBytes(set.Values)...)
	}
	s.proxy = &egress.Proxy{
		Policy:   egress.Policy{Allow: pol.Allow, AllowPrivate: opts.AllowPrivate},
		Resolver: opts.Resolver,
		Dial:     opts.Dial,
		OnDeny:   s.proxyDenied,
		OnTunnel: func(string, string) { s.tunnels.Add(1) },
	}
	if s.decoyed != nil {
		s.proxy.Canary, s.proxy.OnCanary = s.decoyed.Contains, s.canaryTripped
	}
	s.mgr, err = placeholder.NewManager(placeholder.Config{
		Resolver: noResolver{}, Audit: opts.Audit, TTL: pol.TTL,
		MaxUses: pol.MaxSubstitutions, MaxSubstitutions: pol.MaxSubstitutions,
		Upstream: placeholder.Upstream{Roots: opts.UpstreamRoots, Dial: s.proxy.DialContext},
	})
	if err != nil {
		return nil, err
	}
	if err := s.openSessions(pol, lookup); err != nil {
		s.closeSessions(StateClosed)
		return nil, err
	}
	var secrets [][]byte
	for _, ps := range s.sessions {
		for _, v := range ps.env {
			secrets = append(secrets, []byte(v))
		}
	}
	if s.decoys != nil {
		secrets = append(secrets, toBytes(s.decoys.Values)...)
	}
	s.scrubbed = redactor.NewMatcher(secrets...)

	if s.ln, err = listenUnix(opts.Listen); err != nil {
		s.closeSessions(StateClosed)
		return nil, fmt.Errorf("session: listen socket: %w", err)
	}
	if s.ctl, err = listenUnix(opts.Control); err != nil {
		_ = s.ln.Close()
		s.removeSockets(opts.Listen)
		s.closeSessions(StateClosed)
		return nil, fmt.Errorf("session: control socket: %w", err)
	}
	s.lnPath, s.ctlPath = opts.Listen, opts.Control
	s.sockets = map[string]os.FileInfo{}
	for _, p := range []string{s.lnPath, s.ctlPath} {
		if fi, err := os.Lstat(p); err == nil {
			s.sockets[p] = fi
		}
	}
	s.openedAt = time.Now().UTC()
	s.expiresAt = s.openedAt.Add(s.ttl)
	if err := s.emitSession("opened", audit.OutcomeOK, len(s.allow)); err != nil {
		_ = s.ln.Close()
		_ = s.ctl.Close()
		s.removeSockets(s.lnPath, s.ctlPath)
		s.closeSessions(StateClosed)
		return nil, fmt.Errorf("session: audit log: %w", err)
	}
	s.mu.Lock()
	s.timer = time.AfterFunc(s.ttl, func() { s.finish(StateExpired, "") })
	s.mu.Unlock()
	return s, nil
}

func (s *Server) openSessions(pol Policy, lookup TemplateLookup) error {
	for _, c := range pol.Credentials {
		tmpl, err := lookup(c.Provider)
		if err != nil {
			return err
		}
		fields := slices.Sorted(maps.Keys(c.Fields))
		cred := &fileCredential{files: c.Fields}
		if err := cred.check(); err != nil {
			return err
		}
		sess, err := s.mgr.Open(placeholder.OpenRequest{
			Template: tmpl, Fields: fields, Credential: cred, Decoys: s.decoys,
			OnCanary: s.canaryTripped, Observe: s.observe, RequirePlaceholder: true,
		})
		if err != nil {
			return fmt.Errorf("session: open %s: %w", c.Provider, err)
		}
		ps := providerSession{provider: c.Provider, sess: sess, env: map[string]string{}}
		for field, ph := range sess.Placeholders() {
			ps.env[envVar(tmpl, field)] = ph
		}
		b, _ := tmpl.Binding()
		for _, slot := range b.Slots {
			if _, ok := c.Fields[slot.Field]; ok {
				for _, h := range slot.Hosts {
					if !slices.Contains(ps.hosts, h) {
						ps.hosts = append(ps.hosts, h)
					}
				}
			}
		}
		s.sessions = append(s.sessions, ps)
	}
	return nil
}

func (s *Server) closeSessions(reason string) {
	for _, ps := range s.sessions {
		ps.sess.Close(reason)
	}
	s.mgr.Close()
}

func (s *Server) removeSockets(paths ...string) {
	for _, p := range paths {
		// Only the socket this server bound is removed, never a file another process put there since.
		if fi, err := os.Lstat(p); err == nil && p != "" && (s.sockets == nil || os.SameFile(fi, s.sockets[p])) {
			_ = os.Remove(p)
		}
	}
}

func toBytes(in []string) [][]byte {
	out := make([][]byte, len(in))
	for i, v := range in {
		out[i] = []byte(v)
	}
	return out
}

func randomID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("session: random source: %w", err)
	}
	return hex.EncodeToString(b[:]), nil
}

// ID identifies the session on the control socket.
func (s *Server) ID() string { return s.id }

// ExpiresAt is when the session ends by itself.
func (s *Server) ExpiresAt() time.Time { return s.expiresAt }

// Serve accepts connections until the session ends or ctx is done, then returns the final stats.
func (s *Server) Serve(ctx context.Context) Stats {
	s.wg.Add(2)
	go s.acceptLoop()
	go s.controlLoop()
	select {
	case <-s.done:
	case <-ctx.Done():
		s.finish(StateClosed, "signal")
	}
	<-s.done
	s.drain()
	return s.Stats()
}

// Close ends the session with a reason the stats keep.
func (s *Server) Close(reason string) Stats {
	s.finish(StateClosed, reason)
	return s.Stats()
}

// drain lets an in-flight answer reach its caller, then closes control connections.
func (s *Server) drain() {
	deadline := time.Now().Add(2 * time.Second)
	for s.inflight.Load() > 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	s.mu.Lock()
	for c := range s.ctlConns {
		_ = c.Close()
	}
	s.mu.Unlock()
	waited := make(chan struct{})
	go func() { s.wg.Wait(); close(waited) }()
	select {
	case <-waited:
	case <-time.After(drainTimeout):
	}
}

// finish ends the session once: stops listeners, closes connections, records totals, removes sockets.
func (s *Server) finish(state, reason string) {
	s.finishOnce.Do(func() {
		s.mu.Lock()
		s.state, s.closeReason, s.closedAt = state, s.scrub(reason), time.Now().UTC()
		conns := slices.Collect(maps.Keys(s.conns))
		timer := s.timer
		s.mu.Unlock()
		if timer != nil {
			timer.Stop()
		}
		_ = s.ln.Close()
		_ = s.ctl.Close()
		for _, c := range conns {
			_ = c.Close()
		}
		s.closeSessions(state)
		s.removeSockets(s.lnPath, s.ctlPath)
		outcome := audit.OutcomeOK
		if state == StateSuspended {
			outcome = audit.OutcomeDenied
		}
		_ = s.emitSession(state, outcome, len(s.snapshotHosts()))
		close(s.done)
	})
}

// suspend ends the session after the refusal that caused it has been sent.
func (s *Server) suspend() {
	s.suspendOnce.Do(func() {
		s.mu.Lock()
		s.suspending = true
		s.mu.Unlock()
		time.AfterFunc(suspendGrace, func() { s.finish(StateSuspended, "") })
	})
}

func (s *Server) open() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.state == StateOpen && !s.suspending
}

func (s *Server) acceptLoop() {
	defer s.wg.Done()
	for {
		c, err := s.ln.Accept()
		if err != nil {
			if s.stopped() {
				return
			}
			time.Sleep(50 * time.Millisecond)
			continue
		}
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			s.serveConn(c)
		}()
	}
}

func (s *Server) stopped() bool {
	select {
	case <-s.done:
		return true
	default:
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.state != StateOpen
}

type peekedConn struct {
	net.Conn
	r io.Reader
}

func (c *peekedConn) Read(p []byte) (int, error) { return c.r.Read(p) }

// trackedConn counts a guest connection's bytes and lets the server close it on a policy change.
type trackedConn struct {
	net.Conn
	in, out    atomic.Int64
	stat       atomic.Pointer[hostStat]
	srv        *Server
	host, port string
	closed     atomic.Bool
}

func (c *trackedConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 {
		c.in.Add(int64(n))
		c.srv.bytesIn.Add(int64(n))
		if st := c.stat.Load(); st != nil {
			st.bytesIn.Add(int64(n))
		}
	}
	return n, err
}

func (c *trackedConn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	if n > 0 {
		c.out.Add(int64(n))
		c.srv.bytesOut.Add(int64(n))
		if st := c.stat.Load(); st != nil {
			st.bytesOut.Add(int64(n))
		}
	}
	return n, err
}

func (s *Server) serveConn(raw net.Conn) {
	defer func() { _ = raw.Close() }()
	s.connections.Add(1)
	select {
	case s.sem <- struct{}{}:
		defer func() { <-s.sem }()
	default:
		s.noteDenied("", "too_many_connections")
		return
	}
	tc := &trackedConn{Conn: raw, srv: s}
	r := bufio.NewReaderSize(tc, maxRequestLine)
	_ = raw.SetReadDeadline(time.Now().Add(30 * time.Second))
	line, err := r.ReadSlice('\n')
	if err != nil && !errors.Is(err, bufio.ErrBufferFull) {
		if len(line) > 0 {
			s.refuse(tc, http.StatusBadRequest, "bad_request", "malformed request line", "", "bad_request")
		}
		return
	}
	_ = raw.SetReadDeadline(time.Time{})
	method, target, ok := parseRequestLine(line)
	switch {
	case !ok || errors.Is(err, bufio.ErrBufferFull):
		s.refuse(tc, http.StatusBadRequest, "bad_request", "malformed request line", "", "bad_request")
		return
	case method != http.MethodConnect:
		s.refuse(tc, http.StatusForbidden, "plain_http", "keylatch: this session carries CONNECT tunnels only; plain HTTP is refused", requestHost(target), "plain_http")
		return
	}
	if s.decoyed != nil && (s.decoyed.Contains([]byte(target)) || unescapedContains(s.decoyed, target)) {
		s.canaryTripped(target, "connect_target")
		s.refuse(tc, http.StatusForbidden, "canary_tripped", "keylatch: a canary credential was sent; the session is suspended", "", "")
		return
	}
	host, port, nerr := egress.NormalizeAuthority(target)
	if nerr != nil {
		s.refuse(tc, http.StatusBadRequest, "bad_host", "invalid CONNECT target", target, "bad_host")
		return
	}
	if !s.open() {
		s.refuse(tc, http.StatusForbidden, "session_ended", "this keylatch session has ended", host, "session_ended")
		return
	}
	if !s.proxy.Allowed(host, port) {
		reason := s.proxy.Check(context.Background(), host, port, false).Reason
		s.refuse(tc, http.StatusForbidden, "egress_denied", "keylatch: "+s.scrub(host)+" is not reachable from this session", host, reason)
		return
	}

	authority := net.JoinHostPort(host, port)
	var bound *placeholder.Session
	for _, ps := range s.sessions {
		if ps.sess.Binds(authority) {
			bound = ps.sess
			break
		}
	}
	mode := "tunnel"
	if bound != nil {
		mode = "intercept"
	}
	tc.host, tc.port = host, port
	st := s.hostFor(authority, mode)
	tc.stat.Store(st)
	st.bytesIn.Add(tc.in.Load())
	st.bytesOut.Add(tc.out.Load())
	if !s.register(tc) {
		s.refuse(tc, http.StatusForbidden, "session_ended", "this keylatch session has ended", host, "session_ended")
		return
	}
	defer s.unregister(tc)
	// A switch that landed between the check and the registration has already swept.
	if !s.proxy.Allowed(host, port) {
		return
	}
	s.allowed.Add(1)
	st.connections.Add(1)

	// The line is rebuilt from the normalised authority so no later hop reads another spelling.
	head := "CONNECT " + authority + " HTTP/1.1\r\n"
	pc := &peekedConn{Conn: tc, r: io.MultiReader(strings.NewReader(head), r)}
	if bound != nil {
		s.intercepted.Add(1)
		bound.Serve(pc)
		return
	}
	s.proxy.ServeConn(pc)
}

// parseRequestLine reads "METHOD target HTTP/1.x" from a request line.
func parseRequestLine(line []byte) (method, target string, ok bool) {
	f := strings.Fields(string(bytes.TrimRight(line, "\r\n")))
	if len(f) != 3 || !strings.HasPrefix(f[2], "HTTP/1.") {
		return "", "", false
	}
	return f[0], f[1], true
}

// requestHost returns the host of an absolute-form request target.
func requestHost(target string) string {
	if u, err := url.Parse(target); err == nil {
		return u.Host
	}
	return ""
}

func unescapedContains(m *redactor.Matcher, v string) bool {
	d, err := url.QueryUnescape(v)
	return err == nil && d != v && m.Contains([]byte(d))
}

// refuse answers a connection with an error, closes it and counts the denial.
func (s *Server) refuse(conn net.Conn, status int, code, msg, host, reason string) {
	if reason != "" {
		s.denyAudited(host, reason)
	}
	body := fmt.Sprintf(`{"error":%q,"message":%q}`, code, msg)
	_ = conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
	_, _ = fmt.Fprintf(conn, "HTTP/1.1 %d %s\r\nContent-Type: application/json\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s",
		status, http.StatusText(status), len(body), body)
}

func (s *Server) register(tc *trackedConn) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.state != StateOpen || s.suspending {
		return false
	}
	s.conns[tc] = struct{}{}
	return true
}

func (s *Server) unregister(tc *trackedConn) {
	s.mu.Lock()
	delete(s.conns, tc)
	s.mu.Unlock()
}

// hostFor returns a destination's counters; past the table cap they reach only the totals.
func (s *Server) hostFor(authority, mode string) *hostStat {
	s.mu.Lock()
	defer s.mu.Unlock()
	if st, ok := s.hosts[authority]; ok {
		return st
	}
	st := &hostStat{host: authority, mode: mode}
	if len(s.hosts) >= maxStatEntries {
		s.truncated = true
		return st
	}
	s.hosts[authority] = st
	return st
}

// noteDenied records a refusal in the denied table and the totals.
func (s *Server) noteDenied(host, reason string) (first bool) {
	host = s.scrub(host)
	s.deniedTotal.Add(1)
	s.mu.Lock()
	defer s.mu.Unlock()
	k := deniedKey{host, reason}
	d, ok := s.denied[k]
	if !ok {
		if len(s.denied) >= maxStatEntries {
			s.truncated = true
			s.deniedLost++
			// A new pair still gets one audit event, from a small separate budget.
			if _, seen := s.overflowSeen[k]; !seen && len(s.overflowSeen) < overflowAuditBudget {
				s.overflowSeen[k] = struct{}{}
				return true
			}
			return false
		}
		d = &deniedStat{}
		s.denied[k] = d
	}
	d.count++
	d.last = time.Now().UTC()
	return d.count == 1
}

// scrub makes a guest string safe to keep: printable, short, free of placeholders and decoys.
func (s *Server) scrub(v string) string {
	v = strings.ToValidUTF8(v, "?")
	v = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return '?'
		}
		return r
	}, v)
	if len(v) > 253 {
		v = strings.ToValidUTF8(v[:253], "")
	}
	if s.scrubbed != nil && !s.scrubbed.Empty() {
		v = string(s.scrubbed.Redact([]byte(v)))
	}
	return v
}

// proxyDenied handles a refusal the egress proxy made while dialing.
func (s *Server) proxyDenied(host, reason string) { s.denyAudited(host, reason) }

// denyAudited counts a refusal and audits the first one per host and reason; the stats carry the repeats.
func (s *Server) denyAudited(host, reason string) {
	if s.noteDenied(host, reason) && reason != "session_ended" {
		s.emitDenied(host, reason)
	}
}

// emitDenied cannot fail the refusal it records, so an audit error is dropped.
func (s *Server) emitDenied(host, reason string) {
	_ = s.emit(audit.Event{Action: audit.ActionEgressDenied, Outcome: audit.OutcomeDenied, Extra: map[string]any{
		"provider": "egress", "host": s.scrub(host), "reason": reason,
	}})
}

// canaryTripped ends the session: nothing legitimate sends a decoy anywhere.
func (s *Server) canaryTripped(host, where string) {
	conn := ""
	if len(s.sessions) > 0 {
		conn = s.sessions[0].provider
	}
	_ = s.emit(audit.Event{Action: audit.ActionCanaryTripped, Outcome: audit.OutcomeDenied, Extra: map[string]any{
		"connection": conn, "host": s.scrub(host), "where": where, "session_id_hmac": s.id,
	}})
	s.suspend()
}

// observe is told about every request an intercepting session handled.
func (s *Server) observe(o placeholder.Observation) {
	st := s.interceptStat(o.Authority)
	if o.Status != 0 {
		s.requests.Add(1)
		if st != nil {
			st.requests.Add(1)
		}
	}
	if o.Substituted {
		s.substitutions.Add(1)
		if st != nil {
			st.substitutions.Add(1)
		}
	}
	switch o.Outcome {
	case placeholder.OutcomeRefused:
		reason := o.Reason
		if reason == "" {
			reason = "refused"
		}
		s.noteDenied(o.Host, reason)
	case placeholder.OutcomeExhausted:
		s.capOnce.Do(func() {
			s.capReached.Store(true)
			_ = s.emitSession("cap_reached", audit.OutcomeWarn, len(s.snapshotHosts()))
		})
	case placeholder.OutcomeMisuse, placeholder.OutcomeCanary:
		s.suspend()
	}
}

func (s *Server) interceptStat(authority string) *hostStat {
	s.mu.Lock()
	defer s.mu.Unlock()
	if st, ok := s.hosts[authority]; ok && st.mode == "intercept" {
		return st
	}
	return nil
}

func (s *Server) emit(ev audit.Event) error {
	ev.Timestamp = time.Now().UTC()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return s.opts.Audit.Emit(ctx, ev)
}

func (s *Server) emitSession(reason string, outcome audit.Outcome, hosts int) error {
	return s.emit(audit.Event{Action: audit.ActionEgressSession, Outcome: outcome, Extra: map[string]any{
		"reason": reason, "session_id_hmac": s.id, "hosts": hosts,
		"connections": s.connections.Load(), "denied": s.deniedTotal.Load(), "intercepted": s.intercepted.Load(),
		"substitutions": s.substitutions.Load(), "bytes_in": s.bytesIn.Load(), "bytes_out": s.bytesOut.Load(),
	}})
}

func (s *Server) snapshotHosts() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Collect(maps.Keys(s.hosts))
}

// Stats returns the session's counters as they are now.
func (s *Server) Stats() Stats {
	s.mu.Lock()
	defer s.mu.Unlock()
	st := Stats{
		Schema: StatsSchema, Session: s.id, State: s.state, CloseReason: s.closeReason,
		OpenedAt: s.openedAt, ExpiresAt: s.expiresAt, PolicyVersion: s.version,
		Totals: Totals{
			DeniedUntracked: s.deniedLost,
			Connections:     s.connections.Load(), Allowed: s.allowed.Load(), Denied: s.deniedTotal.Load(),
			Intercepted: s.intercepted.Load(), Tunnels: s.tunnels.Load(), Requests: s.requests.Load(),
			Substitutions: s.substitutions.Load(), MaxSubstitutions: s.maxSubs, CapReached: s.capReached.Load(),
			BytesIn: s.bytesIn.Load(), BytesOut: s.bytesOut.Load(), ClosedByPolicy: s.closedBy.Load(),
		},
		Hosts: []HostStats{}, Denied: []DeniedStats{}, PolicyChanges: slices.Clone(s.changes), Truncated: s.truncated,
	}
	if !s.closedAt.IsZero() {
		t := s.closedAt
		st.ClosedAt = &t
	}
	for _, h := range s.hosts {
		st.Hosts = append(st.Hosts, HostStats{
			Host: h.host, Mode: h.mode, Connections: h.connections.Load(), Requests: h.requests.Load(),
			Substitutions: h.substitutions.Load(), BytesIn: h.bytesIn.Load(), BytesOut: h.bytesOut.Load(),
			ClosedByPolicy: h.closedByPolicy.Load(),
		})
	}
	sortedHosts(st.Hosts)
	for k, d := range s.denied {
		st.Denied = append(st.Denied, DeniedStats{Host: k.host, Reason: k.reason, Count: d.count, LastAt: d.last})
	}
	slices.SortFunc(st.Denied, func(a, b DeniedStats) int {
		return strings.Compare(a.Host+"\x00"+a.Reason, b.Host+"\x00"+b.Reason)
	})
	return st
}
