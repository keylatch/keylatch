package session

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"slices"
	"strings"
	"time"

	"github.com/keylatch/keylatch/internal/audit"
	"github.com/keylatch/keylatch/internal/egress"
	"github.com/keylatch/keylatch/internal/registry"
)

// maxControlRequest bounds one control request line.
const maxControlRequest = 64 << 10

// maxControlResponse bounds the answer a client reads.
const maxControlResponse = 16 << 20

// Control methods.
const (
	MethodSession   = "session"
	MethodPolicy    = "policy"
	MethodCheck     = "check"
	MethodSetPolicy = "set_policy"
	MethodStats     = "stats"
	MethodClose     = "close"
)

// Control error codes.
const (
	CodeBadRequest      = "bad_request"
	CodeUnknownMethod   = "unknown_method"
	CodeSessionMismatch = "session_mismatch"
	CodeInvalidPolicy   = "invalid_policy"
	CodeClosed          = "closed"
)

// Request is one line on the control socket.
type Request struct {
	Method  string `json:"method"`
	Session string `json:"session,omitempty"`
	// Host and Resolve parameterise check.
	Host    string `json:"host,omitempty"`
	Resolve bool   `json:"resolve,omitempty"`
	// Allow is the new allowlist of set_policy; absent is an error, empty denies everything.
	Allow *[]string `json:"allow,omitempty"`
	// Reason is kept with the final stats by close.
	Reason string `json:"reason,omitempty"`
}

// Response is one answer line: ok with the method's result fields, or an error.
type Response struct {
	OK      bool   `json:"ok"`
	Error   string `json:"error,omitempty"`
	Message string `json:"message,omitempty"`
	raw     json.RawMessage
}

// UnmarshalJSON keeps the whole document for Decode.
func (r *Response) UnmarshalJSON(b []byte) error {
	type plain Response
	var p plain
	if err := json.Unmarshal(b, &p); err != nil {
		return err
	}
	*r = Response(p)
	r.raw = bytes.Clone(b)
	return nil
}

// Decode reads the result fields into v.
func (r Response) Decode(v any) error { return json.Unmarshal(r.raw, v) }

// Info is the session method's result.
type Info struct {
	Session   string            `json:"session"`
	OpenedAt  time.Time         `json:"opened_at"`
	ExpiresAt time.Time         `json:"expires_at"`
	CAPEM     string            `json:"ca_pem"`
	Env       map[string]string `json:"env"`
	Intercept []string          `json:"intercept"`
}

// PolicyView is the policy method's result: the policy in force.
type PolicyView struct {
	Version          int      `json:"version"`
	Allow            []string `json:"allow"`
	Intercept        []string `json:"intercept"`
	TTLSeconds       int64    `json:"ttl_seconds"`
	MaxSubstitutions int      `json:"max_substitutions"`
	PlainHTTP        bool     `json:"plain_http"`
	BlockedRanges    []string `json:"blocked_ranges"`
}

// CheckReply is the check method's result.
type CheckReply struct {
	Host      string   `json:"host"`
	Port      string   `json:"port"`
	Decision  string   `json:"decision"`
	Reason    string   `json:"reason,omitempty"`
	Addresses []string `json:"addresses"`
	Blocked   []string `json:"blocked"`
}

// PolicyChangeReply is the set_policy method's result.
type PolicyChangeReply struct {
	Version int      `json:"version"`
	Added   []string `json:"added"`
	Removed []string `json:"removed"`
	Closed  int      `json:"closed"`
}

// Info returns what the job needs to use the session; placeholders and decoys, never a credential.
func (s *Server) Info() Info {
	in := Info{Session: s.id, OpenedAt: s.openedAt, ExpiresAt: s.expiresAt, Env: map[string]string{}}
	var pem []byte
	for _, ps := range s.sessions {
		pem = append(pem, ps.sess.CAPEM()...)
		maps.Copy(in.Env, ps.env)
	}
	if s.decoys != nil {
		maps.Copy(in.Env, s.decoys.Env)
	}
	in.CAPEM = string(pem)
	in.Intercept = s.interceptHosts(s.currentAllow())
	return in
}

func (s *Server) currentAllow() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.allow)
}

// interceptHosts lists the bound hosts the allowlist lets through.
func (s *Server) interceptHosts(allow []string) []string {
	out := []string{}
	for _, ps := range s.sessions {
		for _, h := range ps.hosts {
			probe := strings.Replace(h, "*.", "probe.", 1)
			if !slices.ContainsFunc(allow, func(a string) bool { return registry.MatchAuthority(a, probe) }) {
				continue
			}
			entry := strings.ToLower(h)
			if !strings.Contains(entry, ":") {
				entry += ":443"
			}
			if !slices.Contains(out, entry) {
				out = append(out, entry)
			}
		}
	}
	slices.Sort(out)
	return out
}

// PolicyView returns the policy in force.
func (s *Server) PolicyView() PolicyView {
	s.mu.Lock()
	v, allow := s.version, slices.Clone(s.allow)
	s.mu.Unlock()
	ranges := []string{}
	for _, p := range egress.BlockedRanges() {
		ranges = append(ranges, p.String())
	}
	return PolicyView{
		Version: v, Allow: allow, Intercept: s.interceptHosts(allow), TTLSeconds: int64(s.ttl.Seconds()),
		MaxSubstitutions: s.maxSubs, PlainHTTP: false, BlockedRanges: ranges,
	}
}

// Check reports what a connection to host[:port] would meet, without dialing.
func (s *Server) Check(ctx context.Context, hostport string, resolve bool) CheckReply {
	reply := CheckReply{Host: s.scrub(hostport), Decision: "deny", Addresses: []string{}, Blocked: []string{}}
	host, port, err := egress.NormalizeAuthority(hostport)
	if err != nil {
		reply.Reason = "bad_host"
		return reply
	}
	reply.Host, reply.Port = host, port
	res := s.proxy.Check(ctx, host, port, resolve)
	for _, a := range res.Addresses {
		reply.Addresses = append(reply.Addresses, a.String())
	}
	for _, a := range res.Blocked {
		reply.Blocked = append(reply.Blocked, a.String())
	}
	if !res.Allowed {
		reply.Reason = res.Reason
		return reply
	}
	reply.Decision = "tunnel"
	for _, ps := range s.sessions {
		if ps.sess.Binds(net.JoinHostPort(host, port)) {
			reply.Decision = "intercept"
			break
		}
	}
	return reply
}

var errSessionClosed = errors.New("the session has ended")

// SetPolicy replaces the allowlist and closes every open connection whose host left it.
func (s *Server) SetPolicy(allow []string) (PolicyChangeReply, error) {
	clean, err := cleanAllow(allow)
	if err != nil {
		return PolicyChangeReply{}, err
	}
	s.policyMu.Lock()
	defer s.policyMu.Unlock()
	if !s.open() {
		return PolicyChangeReply{}, errSessionClosed
	}
	if err := audit.Ready(s.opts.Audit); err != nil {
		return PolicyChangeReply{}, fmt.Errorf("audit log: %w", err)
	}
	s.mu.Lock()
	old := slices.Clone(s.allow)
	s.mu.Unlock()
	added, removed := diff(old, clean)

	// The change is recorded before it takes effect, so no connection is ever admitted under an unaudited list.
	s.mu.Lock()
	next := s.version + 1
	s.mu.Unlock()
	if err := s.emit(audit.Event{Action: audit.ActionEgressPolicy, Outcome: audit.OutcomeOK, Extra: map[string]any{
		"session_id_hmac": s.id, "version": next, "allow": clean, "added": added, "removed": removed, "closed": s.droppedBy(clean),
	}}); err != nil {
		return PolicyChangeReply{}, fmt.Errorf("audit log: %w", err)
	}
	s.proxy.SetPolicy(egress.Policy{Allow: clean, AllowPrivate: s.opts.AllowPrivate})
	s.mu.Lock()
	s.allow = slices.Clone(clean)
	s.version = next
	version := s.version
	s.mu.Unlock()
	closed := s.closeConns(s.stale())

	s.mu.Lock()
	if len(s.changes) < maxStatEntries {
		s.changes = append(s.changes, PolicyChange{At: time.Now().UTC(), Version: version, Allow: slices.Clone(clean), Closed: closed})
	} else {
		s.truncated = true
	}
	s.mu.Unlock()
	return PolicyChangeReply{Version: version, Added: added, Removed: removed, Closed: closed}, nil
}

// droppedBy counts the open connections a list would not admit.
func (s *Server) droppedBy(allow []string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for c := range s.conns {
		authority := net.JoinHostPort(c.host, c.port)
		if !slices.ContainsFunc(allow, func(a string) bool { return registry.MatchAuthority(a, authority) }) {
			n++
		}
	}
	return n
}

func diff(old, now []string) (added, removed []string) {
	added, removed = []string{}, []string{}
	for _, a := range now {
		if !slices.Contains(old, a) {
			added = append(added, a)
		}
	}
	for _, o := range old {
		if !slices.Contains(now, o) {
			removed = append(removed, o)
		}
	}
	slices.Sort(added)
	slices.Sort(removed)
	return added, removed
}

// stale lists the registered connections the allowlist no longer admits.
func (s *Server) stale() []*trackedConn {
	s.mu.Lock()
	conns := slices.Collect(maps.Keys(s.conns))
	s.mu.Unlock()
	return slices.DeleteFunc(conns, func(c *trackedConn) bool { return s.proxy.Allowed(c.host, c.port) })
}

// closeConns closes both sides of each connection and returns how many it closed.
func (s *Server) closeConns(conns []*trackedConn) int {
	closed := 0
	for _, c := range conns {
		if !c.closed.CompareAndSwap(false, true) {
			continue
		}
		_ = c.Close()
		closed++
		s.closedBy.Add(1)
		if st := c.stat.Load(); st != nil {
			st.closedByPolicy.Add(1)
		}
	}
	if closed > 0 {
		for _, ps := range s.sessions {
			ps.sess.CloseIdle()
		}
	}
	return closed
}

func (s *Server) controlLoop() {
	defer s.wg.Done()
	for {
		c, err := s.ctl.Accept()
		if err != nil {
			if s.stopped() {
				return
			}
			time.Sleep(50 * time.Millisecond)
			continue
		}
		s.mu.Lock()
		s.ctlConns[c] = struct{}{}
		s.mu.Unlock()
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			s.serveControl(c)
		}()
	}
}

func (s *Server) serveControl(c net.Conn) {
	defer func() {
		s.mu.Lock()
		delete(s.ctlConns, c)
		s.mu.Unlock()
		_ = c.Close()
	}()
	r := bufio.NewReaderSize(c, maxControlRequest+2)
	for {
		_ = c.SetReadDeadline(time.Now().Add(5 * time.Minute))
		line, err := r.ReadSlice('\n')
		if errors.Is(err, bufio.ErrBufferFull) {
			s.respond(c, errorBody(CodeBadRequest, "the request is larger than 64 KiB"))
			return
		}
		if err != nil {
			return
		}
		s.inflight.Add(1)
		body := s.handle(bytes.TrimSpace(line))
		s.respond(c, body)
		s.inflight.Add(-1)
	}
}

func (s *Server) respond(c net.Conn, body []byte) {
	_ = c.SetWriteDeadline(time.Now().Add(10 * time.Second))
	_, _ = c.Write(append(body, '\n'))
}

func errorBody(code, msg string) []byte {
	b, _ := json.Marshal(map[string]any{"ok": false, "error": code, "message": msg})
	return b
}

// okBody merges "ok": true into the JSON object of v.
func okBody(v any) []byte {
	raw, err := json.Marshal(v)
	if err != nil {
		return errorBody(CodeBadRequest, err.Error())
	}
	fields := map[string]json.RawMessage{}
	if err := json.Unmarshal(raw, &fields); err != nil {
		return errorBody(CodeBadRequest, err.Error())
	}
	fields["ok"] = json.RawMessage("true")
	out, _ := json.Marshal(fields)
	return out
}

func (s *Server) handle(line []byte) []byte {
	var req Request
	dec := json.NewDecoder(bytes.NewReader(line))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		return errorBody(CodeBadRequest, "the request is not a valid JSON object")
	}
	if req.Session != "" && req.Session != s.id {
		return errorBody(CodeSessionMismatch, "the request names another session")
	}
	switch req.Method {
	case MethodStats:
		return okBody(s.Stats())
	case MethodSession, MethodPolicy, MethodCheck, MethodSetPolicy, MethodClose:
	default:
		return errorBody(CodeUnknownMethod, "unknown method")
	}
	if req.Method != MethodClose && !s.open() {
		return errorBody(CodeClosed, errSessionClosed.Error())
	}
	switch req.Method {
	case MethodSession:
		return okBody(s.Info())
	case MethodPolicy:
		return okBody(s.PolicyView())
	case MethodCheck:
		if strings.TrimSpace(req.Host) == "" {
			return errorBody(CodeBadRequest, "check needs a host")
		}
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		return okBody(s.Check(ctx, req.Host, req.Resolve))
	case MethodSetPolicy:
		if req.Allow == nil {
			return errorBody(CodeBadRequest, "set_policy needs an allow list")
		}
		reply, err := s.SetPolicy(*req.Allow)
		switch {
		case errors.Is(err, errSessionClosed):
			return errorBody(CodeClosed, err.Error())
		case err != nil:
			return errorBody(CodeInvalidPolicy, err.Error())
		}
		return okBody(reply)
	default:
		return okBody(s.Close(req.Reason))
	}
}

// Call sends one request to the control socket; a response with ok false is an error.
func Call(ctx context.Context, path string, req Request) (Response, error) {
	var d net.Dialer
	c, err := d.DialContext(ctx, "unix", path)
	if err != nil {
		return Response{}, fmt.Errorf("egress control: %w", err)
	}
	defer func() { _ = c.Close() }()
	deadline, ok := ctx.Deadline()
	if !ok {
		deadline = time.Now().Add(30 * time.Second)
	}
	_ = c.SetDeadline(deadline)
	b, err := json.Marshal(req)
	if err != nil {
		return Response{}, err
	}
	if _, err := c.Write(append(b, '\n')); err != nil {
		return Response{}, fmt.Errorf("egress control: %w", err)
	}
	line, err := bufio.NewReader(io.LimitReader(c, maxControlResponse)).ReadBytes('\n')
	if err != nil {
		return Response{}, fmt.Errorf("egress control: %w", err)
	}
	var resp Response
	if err := json.Unmarshal(line, &resp); err != nil {
		return Response{}, fmt.Errorf("egress control: %w", err)
	}
	if !resp.OK {
		return resp, fmt.Errorf("egress control: %s: %s", resp.Error, resp.Message)
	}
	return resp, nil
}
