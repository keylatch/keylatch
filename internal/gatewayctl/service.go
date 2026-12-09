// Package gatewayctl runs the default gateway story for the browser UI and the
// desktop app: choose and check a vault backend, start and stop the gateway,
// and issue and revoke the session tokens agents use. Both front ends mount
// the same handlers, so they cannot drift apart.
package gatewayctl

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/keylatch/keylatch/internal/audit"
	"github.com/keylatch/keylatch/internal/backend"
	"github.com/keylatch/keylatch/internal/callerkind"
	"github.com/keylatch/keylatch/internal/config"
	"github.com/keylatch/keylatch/internal/connections"
	"github.com/keylatch/keylatch/internal/gateway"
	"github.com/keylatch/keylatch/internal/gateway/token"
	"github.com/keylatch/keylatch/internal/llmcontext"
	"github.com/keylatch/keylatch/internal/paths"
	"github.com/keylatch/keylatch/internal/presence"
	"github.com/keylatch/keylatch/internal/registry"
)

const defaultGatewayPort = 7878

var (
	// ErrAlreadyRunning is returned by Start when a gateway is up.
	ErrAlreadyRunning = errors.New("the gateway is already running")
	// ErrBackendAlreadySet is returned by ChooseBackend when a different backend is configured and the request does not name it as the one to replace.
	ErrBackendAlreadySet = errors.New("a backend is already configured")
	// ErrBackendAuditUnavailable is returned by ChooseBackend when the audit log cannot record the approval, so the backend was not changed.
	ErrBackendAuditUnavailable = errors.New("the audit log cannot be written, so the backend was not changed")
	// ErrNotVerified is returned by Stop when the PID file's process is not confirmed as the gateway.
	ErrNotVerified = errors.New("the process in the gateway PID file could not be confirmed as the Keylatch gateway; it was not stopped and its PID file was left in place")
	// ErrAuditUnavailable is returned by Issue when the audit log cannot record the decision.
	ErrAuditUnavailable = errors.New("the audit log cannot be written, so no token was issued")
	// ErrStillRunning is returned by Stop when the gateway ignores the request to exit.
	ErrStillRunning = errors.New("the gateway did not exit when asked to stop")
	// ErrPresenceUnavailable means no platform prompt exists that shows what it approves.
	ErrPresenceUnavailable = errors.New("this system has no approval prompt that shows what it approves; issue the token with `keylatch gateway token create` in a terminal")

	actorRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
)

// Options configures a Service.
type Options struct {
	Env   llmcontext.Lookup
	Store connections.Store
	// SigningKey loads the gateway signing key, creating it when create is set.
	SigningKey func(create bool) ([]byte, error)
	// Approve asks the human to approve a privileged action. Nil selects the
	// platform prompt.
	Approve func(ctx context.Context, action presence.Action, summary string) error
	// EnsurePolicy creates the default-deny policy when none exists, so the
	// gateway has something to enforce. Nil skips it.
	EnsurePolicy func() error
	// Process launches and ends the gateway; nil runs `gateway up` from the
	// executable named by Exe, or from this one when Exe is empty.
	Process Process
	Exe     string
	// Backends chooses and checks the vault backend; nil selects the local one.
	Backends BackendOps
	// Verify reports whether pid is a running `gateway` command of Keylatch; nil selects the platform probe.
	Verify func(ctx context.Context, pid int) (matched, checked bool)
	// StopTimeout bounds how long Stop waits for the gateway to exit; zero means five seconds.
	StopTimeout time.Duration
	// Record writes an audit event; nil drops them. A token is not issued when its events cannot be written.
	Record func(ctx context.Context, ev audit.Event) error
}

// Service holds the gateway lifecycle and token operations.
type Service struct {
	opts Options
	mu   sync.Mutex
}

// New returns a Service. Env and SigningKey are required.
func New(opts Options) *Service {
	if opts.Backends == nil {
		opts.Backends = LocalBackends{Env: opts.Env}
	}
	if opts.StopTimeout == 0 {
		opts.StopTimeout = 5 * time.Second
	}
	if opts.Process == nil {
		opts.Process = execProcess{exe: opts.Exe, env: opts.Env}
	}
	if opts.Approve == nil {
		opts.Approve = func(ctx context.Context, action presence.Action, summary string) error {
			return platformApprover(presence.New().Platform, func() []llmcontext.Process { return llmcontext.ChainOf(os.Getpid()) })(ctx, action, summary)
		}
	}
	if opts.Verify == nil {
		opts.Verify = verifyProcess
	}
	return &Service{opts: opts}
}

// platformApprover accepts only the platform prompt as approval, since a window has no terminal to type into.
// The prompt must show the summary, or a request could be approved as if it were another.
func platformApprover(platform presence.Method, ancestry func() []llmcontext.Process) func(context.Context, presence.Action, string) error {
	return func(ctx context.Context, action presence.Action, summary string) error {
		if platform == nil || !presence.ShowsSummary(platform) {
			return ErrPresenceUnavailable
		}
		wrapped := &unavailableIsRefusal{Method: platform}
		r := &presence.Requirer{
			Terminal: func() bool { return true },
			Ancestry: ancestry,
			Ask:      func(presence.Action, string) (bool, error) { return true, nil },
			Platform: wrapped,
			Now:      time.Now,
		}
		_, err := r.Require(ctx, action, summary)
		if err != nil && wrapped.unavailable {
			return ErrPresenceUnavailable
		}
		return err
	}
}

// unavailableIsRefusal turns "method cannot run here" into a refusal, as the prompt is the only check.
type unavailableIsRefusal struct {
	presence.Method
	unavailable bool
}

func (u *unavailableIsRefusal) Confirm(ctx context.Context, action presence.Action, summary string) error {
	err := u.Method.Confirm(ctx, action, summary)
	if errors.Is(err, presence.ErrUnavailable) {
		// Returned as a refusal: Require skips a method that reports itself unavailable.
		u.unavailable = true
		return ErrPresenceUnavailable
	}
	return err
}

// GatewayStatus is the value-free state of the gateway.
type GatewayStatus struct {
	Running      bool   `json:"running"`
	PID          int    `json:"pid,omitempty"`
	Address      string `json:"address"`
	URL          string `json:"url"`
	ActiveTokens int    `json:"active_tokens"`
}

// address resolves where the gateway listens: the environment, then the
// operator config, then the loopback default.
func (s *Service) address() string {
	bind, _ := gateway.ResolveBindAddr(defaultGatewayPort, "", false, s.opts.Env)
	if s.opts.Env != nil && s.opts.Env(gateway.EnvListenKey) != "" {
		return bind
	}
	if cfg, err := config.Load(paths.Config(s.opts.Env)); err == nil && cfg.Gateway != nil && cfg.Gateway.Service != nil && cfg.Gateway.Service.Listen != "" {
		return cfg.Gateway.Service.Listen
	}
	return bind
}

// clientURL turns a listen address into one a local agent can dial.
func clientURL(addr string) string {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return "http://" + addr
	}
	if ip := net.ParseIP(host); host == "" || (ip != nil && ip.IsUnspecified()) {
		host = "127.0.0.1"
	}
	return "http://" + net.JoinHostPort(host, port)
}

// Status reports whether the gateway runs and how an agent reaches it.
func (s *Service) Status() GatewayStatus {
	addr := s.address()
	pid, running := gateway.IsRunning(paths.GatewayPID(s.opts.Env))
	st := GatewayStatus{Running: running, Address: addr, URL: clientURL(addr)}
	if running {
		st.PID = pid
	}
	if toks, err := token.List(token.ListOpts{}, paths.GatewayTokens(s.opts.Env)); err == nil {
		st.ActiveTokens = len(toks)
	}
	return st
}

// Running reports whether the gateway process is up.
func (s *Service) Running() bool {
	_, running := gateway.IsRunning(paths.GatewayPID(s.opts.Env))
	return running
}

// Start launches `gateway up` as an independent process and returns once it
// answers its health probe. A failed start returns the tail of the gateway log.
func (s *Service) Start(ctx context.Context) (GatewayStatus, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	env := s.opts.Env
	if _, running := gateway.IsRunning(paths.GatewayPID(env)); running {
		return s.Status(), ErrAlreadyRunning
	}
	key, err := s.opts.SigningKey(true)
	if err != nil {
		return s.Status(), fmt.Errorf("gateway signing key: %w", err)
	}
	clear(key)
	if s.opts.EnsurePolicy != nil {
		if err := s.opts.EnsurePolicy(); err != nil {
			return s.Status(), fmt.Errorf("default policy: %w", err)
		}
	}

	if err := os.MkdirAll(paths.GatewayDir(env), 0o700); err != nil {
		return s.Status(), err
	}
	logPath := paths.GatewayLog(env)
	var size int64
	if fi, err := os.Stat(logPath); err == nil {
		size = fi.Size()
	}
	exited, abort, err := s.opts.Process.Launch(ctx, logPath)
	if err != nil {
		return s.Status(), err
	}

	deadline := time.After(10 * time.Second)
	tick := time.NewTicker(100 * time.Millisecond)
	defer tick.Stop()
	for {
		select {
		case err := <-exited:
			return s.Status(), &StartError{Reason: fmt.Sprintf("the gateway stopped while starting (%v)", err), Log: logSince(logPath, size)}
		case <-deadline:
			abort()
			return s.Status(), &StartError{Reason: "the gateway did not answer in time", Log: logSince(logPath, size)}
		case <-ctx.Done():
			return s.Status(), ctx.Err()
		case <-tick.C:
			if _, running := gateway.IsRunning(paths.GatewayPID(env)); running && healthy(clientURL(s.address())) {
				return s.Status(), nil
			}
		}
	}
}

func healthy(base string) bool {
	c := http.Client{Timeout: time.Second}
	resp, err := c.Get(base + "/health")
	if err != nil {
		return false
	}
	_ = resp.Body.Close()
	return resp.StatusCode == http.StatusOK
}

// StartError is a failed start with the gateway's own log output kept as lines.
type StartError struct {
	Reason string
	Log    string
}

func (e *StartError) Error() string { return e.Reason + ": " + e.Log }

const (
	maxLogLines = 20
	maxLogBytes = 4096
)

// logSince returns the last lines the gateway wrote to its log after offset, capped in lines and bytes.
func logSince(path string, offset int64) string {
	data, err := os.ReadFile(path)
	if err != nil || int64(len(data)) <= offset {
		return "no output"
	}
	lines := strings.Split(strings.TrimSpace(string(data[offset:])), "\n")
	if len(lines) > maxLogLines {
		lines = lines[len(lines)-maxLogLines:]
	}
	text := strings.Join(lines, "\n")
	if len(text) > maxLogBytes {
		text = text[len(text)-maxLogBytes:]
	}
	return text
}

// Stop signals the one PID it confirmed as a Keylatch `gateway` command and removes the PID file only once that process is gone.
func (s *Service) Stop(ctx context.Context) (GatewayStatus, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	pidPath := paths.GatewayPID(s.opts.Env)
	pid, running := gateway.IsRunning(pidPath)
	if !running {
		return s.Status(), gateway.RemovePID(pidPath)
	}
	if pid == os.Getpid() || pid == os.Getppid() {
		return s.Status(), ErrNotVerified
	}
	if matched, checked := s.opts.Verify(ctx, pid); !checked || !matched {
		return s.Status(), ErrNotVerified
	}
	if err := s.opts.Process.Terminate(pid); err != nil {
		return s.Status(), err
	}
	deadline := time.Now().Add(s.opts.StopTimeout)
	for time.Now().Before(deadline) {
		if !processAlive(pid) {
			if err := gateway.RemovePID(pidPath); err != nil {
				return s.Status(), err
			}
			return s.Status(), nil
		}
		select {
		case <-ctx.Done():
			return s.Status(), ctx.Err()
		case <-time.After(100 * time.Millisecond):
		}
	}
	return s.Status(), ErrStillRunning
}

// ChooseBackend prepares and selects a backend; it shares the lifecycle lock so it cannot interleave with a start.
// The first choice needs nothing more. Once a backend is configured, choosing a different one is a change:
// replace must name the configured backend, and a person must approve it at the platform prompt.
// Choosing the configured backend again leaves the configuration as it is.
func (s *Service) ChooseBackend(ctx context.Context, name, replace string) error {
	want, ok := backend.CanonicalName(name)
	if !ok {
		return ErrUnknownBackend
	}
	s.mu.Lock()
	have, err := s.configuredBackend(ctx)
	switch {
	case err != nil:
		s.mu.Unlock()
		return err
	case have == want:
		s.mu.Unlock()
		return nil
	case have == "":
		defer s.mu.Unlock()
		return s.opts.Backends.Choose(ctx, name)
	}
	s.mu.Unlock()
	if !namesBackend(replace, have) {
		return fmt.Errorf("%w: the configured backend is %q; name it as the backend to replace to change it", ErrBackendAlreadySet, have)
	}
	// Ask only for a change that can happen, so an approval is never spent on a backend this build refuses.
	if err := backend.CheckSupported(want); err != nil {
		return err
	}

	// The prompt can take up to approvalWait; the lifecycle lock is not held meanwhile.
	summary := fmt.Sprintf("Change security setting backend from %q to %q", have, want)
	actx, cancel := context.WithTimeout(ctx, approvalWait)
	defer cancel()
	if err := s.opts.Approve(actx, presence.ActionConfigSet, summary); err != nil {
		_ = s.record(ctx, presenceEvent(presence.ActionConfigSet, summary, err))
		return err
	}
	if err := s.record(ctx, presenceEvent(presence.ActionConfigSet, summary, nil)); err != nil {
		return fmt.Errorf("%w: %v", ErrBackendAuditUnavailable, err)
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	// The approval covers replacing have; if the configuration moved while the prompt was open, it covers nothing.
	if now, err := s.configuredBackend(ctx); err != nil {
		return err
	} else if now != have {
		return fmt.Errorf("%w: the configured backend changed to %q while the approval was open; choose again", ErrBackendAlreadySet, now)
	}
	return s.opts.Backends.Choose(ctx, name)
}

// configuredBackend is the configured backend's canonical name, or the stored name when it is not a known one.
func (s *Service) configuredBackend(ctx context.Context) (string, error) {
	current, err := s.opts.Backends.Current(ctx)
	if err != nil || current == "" {
		return current, err
	}
	if canonical, ok := backend.CanonicalName(current); ok {
		return canonical, nil
	}
	return current, nil
}

// namesBackend reports whether replace names the configured backend have,
// by any of its names, or exactly as stored when have is not a known name.
func namesBackend(replace, have string) bool {
	if replace == "" {
		return false
	}
	if canonical, ok := backend.CanonicalName(replace); ok {
		return canonical == have
	}
	return replace == have
}

// record writes ev detached from ctx's cancellation, so a refusal caused by a timeout is still logged.
func (s *Service) record(ctx context.Context, ev audit.Event) error {
	if s.opts.Record == nil {
		return nil
	}
	return s.opts.Record(context.WithoutCancel(ctx), ev)
}

// TokenInfo is a token record without its secret.
type TokenInfo struct {
	ID           string    `json:"id"`
	Accessor     string    `json:"accessor"`
	Actor        string    `json:"actor"`
	Capabilities []string  `json:"capabilities"`
	IssuedAt     time.Time `json:"issued_at"`
	ExpiresAt    time.Time `json:"expires_at"`
	MaxUses      int       `json:"max_uses,omitempty"`
}

func info(t token.Token) TokenInfo {
	return TokenInfo{ID: t.ID, Accessor: t.Accessor, Actor: t.Actor, Capabilities: t.Capabilities,
		IssuedAt: t.IssuedAt, ExpiresAt: t.ExpiresAt, MaxUses: t.MaxUses}
}

// Tokens lists active session tokens.
func (s *Service) Tokens() ([]TokenInfo, error) {
	toks, err := token.List(token.ListOpts{}, paths.GatewayTokens(s.opts.Env))
	if err != nil {
		return nil, err
	}
	out := make([]TokenInfo, 0, len(toks))
	for _, t := range toks {
		out = append(out, info(t))
	}
	return out, nil
}

// Capabilities lists what a token may be allowed to do: the gateway actions of
// every connected provider.
func (s *Service) Capabilities(ctx context.Context) ([]string, error) {
	statuses, err := connections.Status(ctx, connections.StatusOptions{Namespace: "default"}, s.opts.Store)
	if err != nil {
		return nil, err
	}
	seen := map[string]bool{}
	caps := []string{}
	for _, st := range statuses {
		tmpl, err := registry.Get(st.Connection.Provider)
		if err != nil {
			continue
		}
		for _, c := range tmpl.GatewayCapabilities() {
			if !seen[c] {
				seen[c] = true
				caps = append(caps, c)
			}
		}
	}
	slices.Sort(caps)
	return caps, nil
}

// IssueRequest asks for a session token.
type IssueRequest struct {
	Actor        string   `json:"actor"`
	Capabilities []string `json:"capabilities"`
	TTLMinutes   int      `json:"ttl_minutes"`
	MaxUses      int      `json:"max_uses"`
}

// IssuedToken carries the one-time secret and the settings an agent needs.
type IssuedToken struct {
	TokenInfo
	Token string `json:"token"`
	// Env is what the agent's environment needs.
	Env map[string]string `json:"env"`
}

// ErrInvalid marks a request the caller can correct.
var ErrInvalid = errors.New("invalid request")

// Issue asks a human to approve the token on the platform prompt, then mints it.
func (s *Service) Issue(ctx context.Context, req IssueRequest) (IssuedToken, error) {
	if !actorRE.MatchString(req.Actor) {
		return IssuedToken{}, fmt.Errorf("%w: the agent name uses letters, digits, '.', '_' and '-' (at most 64)", ErrInvalid)
	}
	if len(req.Capabilities) == 0 {
		return IssuedToken{}, fmt.Errorf("%w: allow at least one capability; a token without one reaches nothing", ErrInvalid)
	}
	if req.TTLMinutes < 1 || req.TTLMinutes > 60 {
		return IssuedToken{}, fmt.Errorf("%w: the lifetime is 1 to 60 minutes", ErrInvalid)
	}
	if req.MaxUses < 0 {
		return IssuedToken{}, fmt.Errorf("%w: max uses cannot be negative", ErrInvalid)
	}
	allowed, err := s.Capabilities(ctx)
	if err != nil {
		return IssuedToken{}, err
	}
	for _, c := range req.Capabilities {
		if !slices.Contains(allowed, c) {
			return IssuedToken{}, fmt.Errorf("%w: %q is not offered by a connected provider", ErrInvalid, c)
		}
	}
	ttl := time.Duration(req.TTLMinutes) * time.Minute
	summary := fmt.Sprintf("Allow gateway token for %q: %s, ttl %s, max uses %d", req.Actor, strings.Join(req.Capabilities, ", "), ttl, req.MaxUses)
	if err := s.opts.Approve(ctx, presence.ActionGatewayToken, summary); err != nil {
		_ = s.record(ctx, presenceEvent(presence.ActionGatewayToken, summary, err))
		return IssuedToken{}, err
	}
	if err := s.record(ctx, presenceEvent(presence.ActionGatewayToken, summary, nil)); err != nil {
		return IssuedToken{}, fmt.Errorf("%w: %v", ErrAuditUnavailable, err)
	}
	key, err := s.opts.SigningKey(false)
	if err != nil {
		return IssuedToken{}, fmt.Errorf("gateway signing key: %w", err)
	}
	defer clear(key)
	jwt, t, err := token.Mint(token.TokenSpec{
		Actor:        req.Actor,
		Capabilities: req.Capabilities,
		TTL:          ttl,
		MaxUses:      req.MaxUses,
		Caller:       callerkind.Human,
		StorePath:    paths.GatewayTokens(s.opts.Env),
		SigningKey:   key,
	})
	if err != nil {
		return IssuedToken{}, err
	}
	if err := s.record(ctx, audit.Event{Action: audit.ActionTokenIssue, Outcome: audit.OutcomeOK, Extra: map[string]any{
		"actor": req.Actor, "capabilities": req.Capabilities, "token_id": t.ID, "accessor": t.Accessor, "caller_kind": string(callerkind.Human),
	}}); err != nil {
		if rerr := token.Revoke(t.ID, paths.GatewayTokens(s.opts.Env), key); rerr != nil {
			return IssuedToken{}, fmt.Errorf("%w: %v; token %s could not be revoked, revoke it from the token list: %v", ErrAuditUnavailable, err, t.ID, rerr)
		}
		return IssuedToken{}, fmt.Errorf("%w: %v", ErrAuditUnavailable, err)
	}
	return IssuedToken{
		TokenInfo: info(*t),
		Token:     jwt,
		Env: map[string]string{
			"KEYLATCH_GATEWAY_URL":   clientURL(s.address()),
			"KEYLATCH_GATEWAY_TOKEN": jwt,
		},
	}, nil
}

// presenceEvent is the audit record of one approval attempt, shaped like the CLI's.
func presenceEvent(action presence.Action, summary string, err error) audit.Event {
	ev := audit.Event{Action: audit.ActionPresenceDecision, Outcome: audit.OutcomeOK, Extra: map[string]any{
		"operation": string(action), "method": "platform", "result": "approved",
		"digest": presence.Digest(action, summary), "caller_kind": string(callerkind.Human),
	}}
	if err != nil {
		ev.Outcome = audit.OutcomeDenied
		ev.Extra["result"], ev.Extra["reason"] = "denied", err.Error()
	}
	return ev
}

// Revoke ends a token by id. An unknown id returns token.ErrTokenNotFound.
func (s *Service) Revoke(ctx context.Context, id string) error {
	key, err := s.opts.SigningKey(false)
	if err != nil {
		return fmt.Errorf("gateway signing key: %w", err)
	}
	defer clear(key)
	if err := token.Revoke(id, paths.GatewayTokens(s.opts.Env), key); err != nil {
		return err
	}
	_ = s.record(ctx, audit.Event{Action: audit.ActionTokenRevoke, Outcome: audit.OutcomeOK, Extra: map[string]any{
		"token_id": id, "caller_kind": string(callerkind.Human),
	}})
	return nil
}
