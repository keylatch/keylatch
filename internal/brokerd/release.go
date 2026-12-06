package brokerd

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/keylatch/keylatch/internal/audit"
	"github.com/keylatch/keylatch/internal/backend"
	"github.com/keylatch/keylatch/internal/brokerapi"
	"github.com/keylatch/keylatch/internal/callerkind"
	"github.com/keylatch/keylatch/internal/connections"
	"github.com/keylatch/keylatch/internal/control"
	"github.com/keylatch/keylatch/internal/exitcode"
	"github.com/keylatch/keylatch/internal/registry"
)

// serviceCaller is what the broker proved about the process asking for a
// release. Each system uses the part it can attest: the control group on
// Linux, the per-service SIDs and the image path on Windows.
type serviceCaller struct {
	UID uint32
	// PID is the process that connected (Linux).
	PID int
	// Cgroup is the process's control group path (Linux).
	Cgroup string
	// ServiceSIDs are the per-service SIDs in the process token (Windows).
	ServiceSIDs []string
	// Exe is the process's image path (Windows, macOS).
	Exe string
	// Audit is the audit token the kernel attached to the connection's peer
	// (macOS).
	Audit []byte
	// ParentPID is the process's parent (macOS: launchd starts a service).
	ParentPID int
}

// peer names the caller for the refusal limiter: its service SIDs when it has
// any, its account number otherwise.
func (c serviceCaller) peer() string {
	if len(c.ServiceSIDs) > 0 {
		return strings.Join(c.ServiceSIDs, ",")
	}
	return fmt.Sprintf("uid:%d", c.UID)
}

// serviceEnv maps a connection to the environment variables its runtime
// contract names: the injection rules of its provider template, or, for a
// connection with no template, one variable named after the connection.
func (s storeSecrets) serviceEnv(ctx context.Context, connection string) ([]brokerapi.ServiceEnv, error) {
	if tmpl, err := registry.Get(connection); err == nil && len(tmpl.InjectionRules) > 0 {
		out := make([]brokerapi.ServiceEnv, 0, len(tmpl.InjectionRules))
		for _, r := range tmpl.InjectionRules {
			v, _, err := s.st.Get(ctx, connections.SecretFieldPath("default", tmpl.Category, connection, r.Source))
			if err != nil {
				wipe(out)
				return nil, fmt.Errorf("field %q of %q: %w", r.Source, connection, err)
			}
			out = append(out, brokerapi.ServiceEnv{Name: r.EnvVar, Value: v})
		}
		return out, nil
	}
	p, err := s.find(ctx, connection, []string{"", "value", "token", "api_key"})
	if err != nil {
		return nil, err
	}
	v, _, err := s.st.Get(ctx, p)
	if err != nil {
		return nil, err
	}
	return []brokerapi.ServiceEnv{{Name: envName(connection), Value: v}}, nil
}

func wipe(env []brokerapi.ServiceEnv) {
	for i := range env {
		clear(env[i].Value)
	}
}

func envName(connection string) string {
	var b strings.Builder
	for _, r := range strings.ToUpper(connection) {
		if r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' {
			b.WriteRune(r)
		} else {
			b.WriteByte('_')
		}
	}
	return b.String()
}

// credentialPaths reports whether a connection has anything stored.
func (s storeSecrets) credentialPaths(ctx context.Context, connection string) ([]brokerapi.ServiceEnv, error) {
	env, err := s.serviceEnv(ctx, connection)
	wipe(env)
	return env, err
}

// denyEvery is how often one refusal (same peer and reason) is written to the
// audit log; a process that retries a refused release in a loop would otherwise
// fill the log. The count of the refusals in between is recorded. denyCeiling
// bounds the refusals written in one such period for all peers together, so
// many peers cannot fill it either.
const (
	denyEvery   = 30 * time.Second
	denyCeiling = 100
	// denyDropCap bounds the count kept for one refusal, and denyKeys the number
	// of refusals counted at once.
	denyDropCap = 10_000
	denyKeys    = 1024
)

// denyLimiter remembers when each refusal was last recorded.
type denyLimiter struct {
	mu      sync.Mutex
	last    map[string]time.Time
	dropped map[string]int
	period  time.Time
	written int
}

// allow reports whether the refusal key should be recorded now, and how many
// were skipped since it last was.
func (l *denyLimiter) allow(key string, now time.Time) (bool, int) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.last == nil {
		l.last, l.dropped = map[string]time.Time{}, map[string]int{}
	}
	if now.Sub(l.period) >= denyEvery {
		l.period, l.written = now, 0
	}
	if t, ok := l.last[key]; ok && now.Sub(t) < denyEvery {
		l.drop(key)
		return false, 0
	}
	if l.written >= denyCeiling {
		l.drop(key)
		return false, 0
	}
	l.written++
	if len(l.last) > 1024 {
		l.last, l.dropped = map[string]time.Time{}, map[string]int{}
	}
	n := l.dropped[key]
	l.last[key], l.dropped[key] = now, 0
	return true, n
}

// drop counts a refusal that was not recorded. The count stops at denyDropCap
// per key and the table at denyKeys keys, so a process that never stops cannot
// grow either.
func (l *denyLimiter) drop(key string) {
	if _, ok := l.dropped[key]; !ok && len(l.dropped) >= denyKeys {
		return
	}
	if l.dropped[key] < denyDropCap {
		l.dropped[key]++
	}
}

// denyService records why a release was refused and answers without saying.
// The reason goes to the audit log; the caller may be an agent probing.
func (s *Server) denyService(ctx context.Context, res callerkind.Result, c serviceCaller, connection, reason string) brokerapi.Response {
	if ok, skipped := s.denials.allow(c.peer()+"\x00"+reason, s.cfg.Now()); ok {
		signals := []string{reason}
		if skipped > 0 {
			signals = append(signals, fmt.Sprintf("%d similar refusals not recorded", skipped))
		}
		logAuditLoss("security.block", s.cfg.Audit.Emit(ctx, audit.Event{Action: audit.ActionSecurityBlock, Outcome: audit.OutcomeDenied, Extra: map[string]any{
			"command": "service.release " + connection, "signals": signals, "caller_kind": string(res.Kind),
		}}))
	}
	return fail(brokerapi.CodeRefused, exitcode.SecurityBlock, errors.New("the credential cannot be released to this process"))
}

// releaseService answers a release request that arrived through a user's
// partition. The peer is one of the broker's users, never a service, so only
// what a user process can show is passed on.
func (s *Server) releaseService(ctx context.Context, uid uint32, pid int, cgroup string, res callerkind.Result, req brokerapi.Request) brokerapi.Response {
	return s.releaseTo(ctx, serviceCaller{UID: uid, PID: pid, Cgroup: cgroup}, res, req)
}

// releaseTo hands a connection to a service that proves it is the enrolled
// one. The system decides what proves it (bindService); what follows is the
// same everywhere: the policy gate, the value from the owner's store, and an
// audit event written before the value leaves. Any mismatch is refused and
// audited as a security block.
func (s *Server) releaseTo(ctx context.Context, c serviceCaller, res callerkind.Result, req brokerapi.Request) brokerapi.Response {
	sr := req.Service
	if res.Kind == callerkind.Agent {
		return s.denyService(ctx, res, c, sr.Connection, "agent caller")
	}
	e, unit, refused := s.bindService(ctx, c, res, req)
	if refused != nil {
		return *refused
	}
	p, err := s.partition(ctx, e.Owner)
	if err != nil {
		return fail(brokerapi.CodeUnavailable, exitcode.OperationFailed, err)
	}
	if err := p.policy.Gate(ctx, res); err != nil {
		return fail(brokerapi.CodeRefused, exitcode.SecurityBlock, err)
	}
	if err := audit.Ready(s.cfg.Audit); err != nil {
		return auditFailure(err)
	}
	src := secretStore(p.store)
	if p.sourceStore != nil {
		src = p.sourceStore
	}
	env, err := storeSecrets{src}.serviceEnv(ctx, sr.Connection)
	if err != nil {
		if errors.Is(err, backend.ErrNotFound) {
			return fail(brokerapi.CodeNotFound, exitcode.Missing, errors.New("the connection has no stored value"))
		}
		return fail(brokerapi.CodeUnavailable, exitcode.OperationFailed, err)
	}
	if err := p.audit.Emit(ctx, audit.Event{Action: audit.ActionRelease, Outcome: audit.OutcomeOK, Extra: map[string]any{
		"connection": sr.Connection, "unit": unit, "caller_kind": string(callerkind.Service),
	}}); err != nil {
		wipe(env)
		return auditFailure(err)
	}
	return brokerapi.Response{OK: true, Service: &brokerapi.ServiceResult{Env: env}}
}

const (
	// serviceOnlyConns bounds the service-only connections served at once, and
	// serviceOnlyRead how long one may take to send its request.
	serviceOnlyConns = 16
	serviceOnlyRead  = 3 * time.Second
	// serviceOnlyLine bounds the request a service-only peer may send.
	serviceOnlyLine = 64 << 10
)

// connSlots counts the connections being served, one set per Server.
type connSlots struct{ n atomic.Int32 }

// take reserves a slot, or reports that max are in use.
func (c *connSlots) take(max int32) bool {
	if c.n.Add(1) > max {
		c.n.Add(-1)
		return false
	}
	return true
}

func (c *connSlots) release() { c.n.Add(-1) }

// serveServiceOnly answers a peer whose account may not use the broker in
// general, as system services' accounts may not. It serves one thing: the
// release of a credential to an enrolled unit.
func (s *Server) serveServiceOnly(ctx context.Context, conn control.Conn, id *Identity) {
	deny := func() {
		refuse(conn, control.CodeRefused, exitcode.SecurityBlock, "the caller may not use the broker")
	}
	if !s.serviceConns.take(serviceOnlyConns) {
		refuse(conn, control.CodeRefused, exitcode.SecurityBlock, "the broker is busy with other services; retry")
		return
	}
	defer s.serviceConns.release()
	_ = conn.SetReadDeadline(time.Now().Add(serviceOnlyRead))
	line, err := bufio.NewReader(io.LimitReader(conn, serviceOnlyLine)).ReadBytes('\n')
	_ = conn.SetReadDeadline(time.Time{})
	if err != nil {
		deny()
		return
	}
	req, err := brokerapi.Decode(line)
	if err != nil || req.Op != brokerapi.OpServiceRelease {
		deny()
		return
	}
	if err := id.Verify(); err != nil {
		refuse(conn, control.CodeRefused, exitcode.SecurityBlock, err.Error())
		return
	}
	caller, err := callerOf(conn, id)
	if err != nil {
		refuse(conn, control.CodeRefused, exitcode.SecurityBlock, err.Error())
		return
	}
	// The process must still be the one identified when the connection opened.
	if err := id.Verify(); err != nil {
		refuse(conn, control.CodeRefused, exitcode.SecurityBlock, err.Error())
		return
	}
	resp := s.releaseTo(ctx, caller, callerkind.Result{Kind: callerkind.Host}, req)
	b, _ := json.Marshal(resp)
	_, _ = conn.Write(append(b, '\n'))
}
