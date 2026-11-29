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
	"runtime"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/keylatch/keylatch/internal/callerkind"
	"github.com/keylatch/keylatch/internal/config"
	"github.com/keylatch/keylatch/internal/connections"
	kexec "github.com/keylatch/keylatch/internal/exec"
	"github.com/keylatch/keylatch/internal/gateway"
	"github.com/keylatch/keylatch/internal/gateway/token"
	"github.com/keylatch/keylatch/internal/llmcontext"
	"github.com/keylatch/keylatch/internal/paths"
	"github.com/keylatch/keylatch/internal/presence"
	"github.com/keylatch/keylatch/internal/registry"
)

const defaultGatewayPort = 7878

// verifyUnsupported is true where the ps probe does not exist; the CLI's
// `gateway down` signals unverified there too.
var verifyUnsupported = runtime.GOOS == "windows"

var (
	// ErrAlreadyRunning is returned by Start when a gateway is up.
	ErrAlreadyRunning = errors.New("the gateway is already running")
	// ErrNotVerified is returned by Stop when the process in the PID file
	// cannot be confirmed as a Keylatch process.
	ErrNotVerified = errors.New("the process in the gateway PID file could not be confirmed as Keylatch; it was not stopped")
	// ErrPresenceUnavailable means no platform prompt exists to approve a token.
	ErrPresenceUnavailable = errors.New("this system has no platform approval prompt; issue the token with `keylatch gateway token create` in a terminal")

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
	// Verify reports whether pid is a Keylatch process; nil selects the ps probe.
	Verify func(ctx context.Context, pid int) (matched, checked bool)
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
	if opts.Process == nil {
		opts.Process = execProcess{exe: opts.Exe}
	}
	if opts.Approve == nil {
		opts.Approve = platformApprove
	}
	if opts.Verify == nil {
		opts.Verify = func(ctx context.Context, pid int) (bool, bool) {
			return gateway.VerifyProcessIdentity(ctx, kexec.DefaultRunner, kexec.Resolve("ps"), pid)
		}
	}
	return &Service{opts: opts}
}

// platformApprove accepts only the platform prompt (polkit, Touch ID, Windows
// Hello) as proof of presence: a window has no terminal to type into. Without
// that prompt the action is refused, and the harness ancestry check still applies.
func platformApprove(ctx context.Context, action presence.Action, summary string) error {
	base := presence.New()
	if base.Platform == nil {
		return ErrPresenceUnavailable
	}
	r := &presence.Requirer{
		Terminal: func() bool { return true },
		Ancestry: func() []llmcontext.Process { return llmcontext.ChainOf(os.Getpid()) },
		Ask:      func(presence.Action, string) (bool, error) { return true, nil },
		Platform: unavailableIsRefusal{base.Platform},
		Now:      time.Now,
	}
	_, err := r.Require(ctx, action, summary)
	return err
}

// unavailableIsRefusal turns "method cannot run here" into a refusal, because
// with no terminal step the platform prompt is the only check.
type unavailableIsRefusal struct{ presence.Method }

func (u unavailableIsRefusal) Confirm(ctx context.Context, action presence.Action, summary string) error {
	err := u.Method.Confirm(ctx, action, summary)
	if errors.Is(err, presence.ErrUnavailable) {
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
			return s.Status(), fmt.Errorf("the gateway stopped while starting (%v): %s", err, logSince(logPath, size))
		case <-deadline:
			abort()
			return s.Status(), fmt.Errorf("the gateway did not answer in time: %s", logSince(logPath, size))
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

// logSince returns what the gateway wrote to its log after offset, trimmed to
// the last few lines.
func logSince(path string, offset int64) string {
	data, err := os.ReadFile(path)
	if err != nil || int64(len(data)) <= offset {
		return "no output"
	}
	text := strings.TrimSpace(string(data[offset:]))
	if len(text) > 800 {
		text = text[len(text)-800:]
	}
	return text
}

// Stop terminates the gateway after confirming the PID file names a Keylatch
// process. A stale PID file is removed. Stopping a stopped gateway succeeds.
func (s *Service) Stop(ctx context.Context) (GatewayStatus, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	pidPath := paths.GatewayPID(s.opts.Env)
	pid, running := gateway.IsRunning(pidPath)
	if !running {
		return s.Status(), gateway.RemovePID(pidPath)
	}
	matched, checked := s.opts.Verify(ctx, pid)
	switch {
	case checked && !matched:
		return s.Status(), gateway.RemovePID(pidPath)
	case !checked && !verifyUnsupported:
		return s.Status(), ErrNotVerified
	}
	if err := s.opts.Process.Terminate(pidPath); err != nil {
		return s.Status(), err
	}
	for range 50 {
		if _, still := gateway.IsRunning(pidPath); !still {
			break
		}
		select {
		case <-ctx.Done():
			return s.Status(), ctx.Err()
		case <-time.After(100 * time.Millisecond):
		}
	}
	return s.Status(), nil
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
	if err := s.opts.Approve(ctx, presence.ActionGatewayToken,
		fmt.Sprintf("Allow gateway token for %q: %s, ttl %s, max uses %d", req.Actor, strings.Join(req.Capabilities, ", "), ttl, req.MaxUses)); err != nil {
		return IssuedToken{}, err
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
	return IssuedToken{
		TokenInfo: info(*t),
		Token:     jwt,
		Env: map[string]string{
			"KEYLATCH_GATEWAY_URL":   clientURL(s.address()),
			"KEYLATCH_GATEWAY_TOKEN": jwt,
		},
	}, nil
}

// Revoke ends a token by id.
func (s *Service) Revoke(id string) error {
	key, err := s.opts.SigningKey(false)
	if err != nil {
		return fmt.Errorf("gateway signing key: %w", err)
	}
	defer clear(key)
	return token.Revoke(id, paths.GatewayTokens(s.opts.Env), key)
}
