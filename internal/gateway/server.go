// Package gateway implements the local typed provider gateway server.
//
// Security invariants:
//   - gateway binds to 127.0.0.1 only by default.
//   - root credential bytes are zeroed after upstream call returns.
//   - no /debug, /admin, /health/raw endpoints.
//   - LLMSession derived from JWT claim, NEVER from gateway's os.Getenv.
//   - child env contains ONLY KEYLATCH_SESSION_TOKEN + KEYLATCH_GATEWAY_URL.
//   - substitution prevention enforced on every request.
//   - ErrExchangeUnsupported → 503 with Remediation string; never fall back to a direct mode.
package gateway

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/netip"
	"path/filepath"
	"strings"
	"time"

	"github.com/keylatch/keylatch/internal/backend"
	"github.com/keylatch/keylatch/internal/budget"
	"github.com/keylatch/keylatch/internal/gateway/route"
	"github.com/keylatch/keylatch/internal/gateway/staticbroker"
	"github.com/keylatch/keylatch/internal/llmcontext"
	"github.com/keylatch/keylatch/internal/paths"
	"github.com/keylatch/keylatch/internal/policy"
	"github.com/keylatch/keylatch/internal/policy/connpolicy"
	"github.com/keylatch/keylatch/internal/policy/enforce"
	"github.com/keylatch/keylatch/internal/registry"
	"github.com/keylatch/keylatch/internal/ui"
	"github.com/keylatch/keylatch/internal/version"
)

// newProviderHTTPClient returns a tuned *http.Client for a provider.
// One client is created per provider at server startup (gap P1): this enables
// TLS session reuse and connection pooling across requests to the same host.
//
// Only same-origin HTTPS redirects are followed: the injected credential
// belongs to the validated host, so any other 3xx answer is returned to the
// caller unchanged instead of being chased with the credential attached. The
// dialer connects only to the addresses the SSRF gate checked for the request.
func newProviderHTTPClient() *http.Client {
	transport := &http.Transport{
		DialContext: pinnedDialContext((&net.Dialer{
			Timeout:   10 * time.Second,
			KeepAlive: 30 * time.Second,
		}).DialContext),
		MaxIdleConnsPerHost: 10,
		IdleConnTimeout:     90 * time.Second,
		TLSHandshakeTimeout: 10 * time.Second,
	}
	return &http.Client{Transport: transport, Timeout: 25 * time.Second, CheckRedirect: providerRedirectPolicy}
}

// providerRedirectPolicy follows only same-origin HTTPS redirects so injected credentials never leave the SSRF-validated host.
func providerRedirectPolicy(req *http.Request, via []*http.Request) error {
	if len(via) >= 10 {
		return errors.New("gateway: stopped after 10 redirects")
	}
	orig := via[0].URL
	if req.URL.Scheme != "https" || !strings.EqualFold(req.URL.Host, orig.Host) {
		return http.ErrUseLastResponse
	}
	return nil
}

// Mode describes how the gateway runs.
type Mode string

const (
	ModeLocalProcess Mode = "local_process"
	ModeDocker       Mode = "docker"
)

// VaultReader is the minimal interface the gateway needs to read credentials.
// This avoids a direct dependency on backend.Backend from the gateway package,
// keeping import cycles away and allowing stub injection in tests.
type VaultReader interface {
	Get(ctx context.Context, path string) ([]byte, backend.Meta, error)
}

// ServerOptions configures a Gateway Server.
type ServerOptions struct {
	Bind string // default "127.0.0.1:7878"; NEVER "0.0.0.0" except --unsafe-bind-all + !LLM
	// Listener, when set, is the socket the server accepts on, instead of one it
	// binds itself. Bind is then its address (an empty Bind takes it; another one
	// is refused), so the checks on Bind apply to it.
	Listener   net.Listener
	PolicyPath string
	// MaxBody is the largest request body inspected and forwarded; larger
	// bodies are rejected. Zero means DefaultMaxBody.
	MaxBody int64
	// StreamIdleTimeout ends a streamed response (SSE, newline-delimited or
	// chunked JSON) that has had no upstream bytes for this long. Zero means
	// DefaultStreamIdleTimeout.
	StreamIdleTimeout time.Duration
	// StreamMaxBytes is the most a streamed response may carry, after
	// decoding; the per-response size limit of buffered responses does not
	// apply to streams. Zero means DefaultStreamMaxBytes.
	StreamMaxBytes int64
	// StreamMaxDuration is the longest a streamed response may stay open. Zero
	// means DefaultStreamMaxDuration.
	StreamMaxDuration time.Duration
	SigningKey        []byte // 32-byte; unwrapped from the KEK-wrapped gateway signing key
	AuditLogger       AuditSink
	NoAudit           bool // credential reads proceed with AuditLogger nil; set only for a gateway a human started
	Mode              Mode
	Env               llmcontext.Lookup
	ApprovalsDir      string
	TokenStorePath    string
	AllowExternalBind bool // Requires explicit opt-in AND non-LLM session
	// Vault is the credential store. When nil, requests to routes with a
	// non-empty SecretRef fail with 503 vault_not_configured.
	Vault VaultReader
	// OverrideHTTPClient replaces ALL per-provider and default HTTP clients.
	// Use only in tests to intercept upstream calls.
	OverrideHTTPClient *http.Client

	Metrics *ui.MetricsCollector

	// Budget enforces per-actor budget limits on gateway requests. When nil,
	// no budget enforcement is applied.
	Budget budget.BudgetCounter

	// DefaultBudgets are operator-wide request budgets, each counted per actor
	// across every connection, beside the budgets the policy's rules carry.
	// Either kind makes the gateway keep persistent counters under
	// paths.GatewayBudgets(Env) unless Budget is set.
	DefaultBudgets []policy.RequestBudget

	// AllowSources restricts callers to these source prefixes, checked against
	// the TCP peer address before any other processing. Empty allows every
	// source the bind address already admits.
	AllowSources []netip.Prefix

	// AllowAnySource lets a non-loopback bind run without AllowSources. It is
	// the operator's explicit choice (allow_any_source) to accept any caller
	// that can reach the listener.
	AllowAnySource bool

	// GitHubMint, when set, serves POST /mint/github.
	GitHubMint *GitHubMintOptions

	// Info, when set, is served as JSON at GET /info to callers holding any
	// valid session token. It must hold no secret.
	Info any
}

// Server is the local gateway HTTP server.
type Server struct {
	opts     ServerOptions
	router   *route.Router
	broker   *staticbroker.Broker
	ssrfGate *SSRFGate
	httpSrv  *http.Server
	vault    VaultReader
	// httpClients is a pre-built pool of HTTP clients keyed by provider name.
	// One client per provider enables TLS session reuse and connection pooling
	// across requests to the same upstream host (gap P1).
	httpClients map[string]*http.Client
	// defaultHTTPClient is used for providers not in httpClients.
	defaultHTTPClient *http.Client
	// budget enforces per-actor limits; nil → no enforcement.
	budget budget.BudgetCounter
	// budgetCloser flushes the counter the gateway opened itself.
	budgetCloser io.Closer
	// actorHashKey is the domain-separated key for HMAC'ing actor IDs in
	// budget denial receipts (derived from SigningKey, never the raw key).
	actorHashKey []byte
	// policy is the rules policy loaded and validated at startup. nil means
	// the rules file does not exist; Step 6 still decides every request, and
	// with no policy of any kind it denies.
	policy *policy.Policy
	// enforcer decides every request. nil selects enforce.Default().
	enforcer *enforce.Enforcer
}

// decider returns the Enforcer Step 6 asks.
func (s *Server) decider() *enforce.Enforcer {
	if s.enforcer != nil {
		return s.enforcer
	}
	return enforce.Default()
}

// RuntimeDecision describes the routing + credential decision for a request.
type RuntimeDecision struct {
	Runtime    string
	Credential string // "keylatch_session_token"|"provider_ephemeral"|"provider_root"
	PolicyID   string
	ApprovalID string
	Reason     string
	Warnings   []string
}

// RuntimeReceipt is the value-free receipt returned to callers.
type RuntimeReceipt struct {
	Runtime         string   `json:"runtime"`
	ActorHMAC       string   `json:"actor_hmac"`
	Connection      string   `json:"connection"`
	Capability      string   `json:"capability"`
	CommandHMAC     string   `json:"command_hmac,omitempty"`
	CWDHMAC         string   `json:"cwd_hmac,omitempty"`
	PolicyDecision  string   `json:"policy_decision"`
	CredentialShape string   `json:"credential_shape"`
	TokenAccessor   string   `json:"token_accessor,omitempty"`
	AllowedHosts    []string `json:"allowed_hosts,omitempty"`
	TTLSeconds      int      `json:"ttl_seconds,omitempty"`
	MaxUses         int      `json:"max_uses,omitempty"`
	ExitCode        int      `json:"exit_code,omitempty"`
	DurationMS      int64    `json:"duration_ms,omitempty"`
}

// New creates and configures a Gateway Server.
//
// - Compiles routes from registry.List() (all gateway-supporting templates).
// - Validates SigningKey length == 32.
// - Refuses to bind !127.0.0.1 unless AllowExternalBind AND !LLM session.
// - Creates broker, registers it as vault lock subscriber.
func New(opts ServerOptions) (*Server, error) {
	// Validate signing key.
	if len(opts.SigningKey) != 32 {
		return nil, fmt.Errorf("gateway: signing key must be 32 bytes")
	}

	// Default bind address.
	if opts.Listener != nil {
		addr := opts.Listener.Addr().String()
		if opts.Bind == "" {
			opts.Bind = addr
		}
		if opts.Bind != addr {
			return nil, fmt.Errorf("gateway: the listener is on %s, not on the bind address %s", addr, opts.Bind)
		}
	}
	if opts.Bind == "" {
		opts.Bind = "127.0.0.1:7878"
	}

	// Refuse non-loopback bind unless explicitly opted in AND not LLM session.
	if !isLoopbackBind(opts.Bind) {
		if !opts.AllowExternalBind {
			return nil, fmt.Errorf("gateway: refusing non-loopback bind %q — use --unsafe-bind-all to override (non-LLM sessions only)", opts.Bind)
		}
		if len(opts.AllowSources) == 0 && !opts.AllowAnySource {
			return nil, fmt.Errorf("gateway: refusing non-loopback bind %q without a source allowlist (set allow_source)", opts.Bind)
		}
		// Check LLM session.
		env := opts.Env
		if env == nil {
			env = llmcontext.DefaultLookup
		}
		if llmcontext.IsLLMSession(env) {
			return nil, fmt.Errorf("gateway: refusing non-loopback bind in LLM session")
		}
	}

	// Compile routes from all registered templates.
	templates := registry.List()
	router, err := route.Compile(templates)
	if err != nil {
		return nil, fmt.Errorf("gateway: compile routes: %w", err)
	}

	// Load and validate the rules policy at startup.
	//
	// A rules file that does not exist yet is not an error: Step 6 still
	// decides every request, and with no policy of any kind it denies. Any
	// other Load failure (malformed JSON, bad permissions, invalid schema)
	// fails server startup — starting a gateway with a policy file the
	// operator believes is active but which cannot actually be read would be
	// worse than refusing to start.
	var loadedPolicy *policy.Policy
	if opts.PolicyPath != "" {
		p, err := policy.Load(opts.PolicyPath)
		switch {
		case err == nil:
			// Review finding (2026-08-06, blocking): ModePermissive is only
			// legal outside LLM sessions (policy.Check panics whenever
			// req.LLMSession && Mode==ModePermissive — see policy.go's
			// invariant check). The gateway can receive LLMSession=true
			// requests on every request (t.LLMSession comes from the
			// verified JWT, Step 5b), so a permissive-mode policy file is
			// never safe to load here — reject it at startup instead of
			// letting the first LLM-session request panic mid-handler.
			if p.Mode == policy.ModePermissive {
				return nil, fmt.Errorf(
					"gateway: policy %q has mode=%q — permissive mode is not valid for a gateway-loaded policy "+
						"(the gateway can always receive LLM-session requests, which permissive mode forbids; use %q instead)",
					opts.PolicyPath, p.Mode, policy.ModeEnforcing)
			}
			// Review finding (2026-08-06): the gateway's
			// policy.Request never sets Command/CWD (handler.go's Step 6 —
			// there is no shell command or working directory for an HTTP
			// request), so a rule with a non-empty Commands or CWDs
			// constraint can never match gateway traffic (ruleMatches
			// treats a non-empty pattern list as required, and
			// match.MatchCommand("", nil)/match.MatchCWD(pattern, "") only
			// ever succeed for a bare "*"). A rule authored for CLI
			// enforcement (the run path populates both) and reused
			// verbatim for the gateway would silently never apply, with
			// no error anywhere. Reject such rules at load time instead.
			if badRules := rulesWithGatewayUnsupportedFields(p.Rules); len(badRules) > 0 {
				return nil, fmt.Errorf(
					"gateway: policy %q has rule(s) with commands/cwds constraints, which never match gateway "+
						"traffic (the gateway has no shell command or working directory to match against): %s — "+
						"remove the commands/cwds fields, or use a separate policy file for direct/CLI enforcement",
					opts.PolicyPath, strings.Join(badRules, ", "))
			}
			loadedPolicy = &p
		case errors.Is(err, fs.ErrNotExist):
			// Not created yet; every request is denied until it is.
		default:
			return nil, fmt.Errorf("gateway: load policy: %w", err)
		}
	}

	// Connection policy documents beside the rules file are validated now too,
	// so a broken document stops the gateway instead of denying its
	// connection's requests one by one.
	var enforcer *enforce.Enforcer
	if opts.PolicyPath != "" {
		env := opts.Env
		if env == nil {
			env = llmcontext.DefaultLookup
		}
		enforcer = &enforce.Enforcer{
			PolicyPath: opts.PolicyPath,
			PolicyDir:  filepath.Join(filepath.Dir(opts.PolicyPath), "policy.d"),
			GrantPath:  paths.Grants(env),
			Rules:      loadedPolicy,
		}
		if _, err := (connpolicy.Store{Dir: enforcer.PolicyDir}).LoadAll(); err != nil {
			return nil, fmt.Errorf("gateway: %w", err)
		}
	}

	counter, budgetCloser, err := openBudget(opts, loadedPolicy)
	if err != nil {
		return nil, err
	}

	b := staticbroker.New()

	// Build per-provider HTTP client pool (gap P1).
	// One tuned *http.Client per provider enables TLS session reuse and
	// connection pooling; allocating a new client per request prevents both.
	//
	// OverrideHTTPClient (tests only) replaces all clients with the provided one.
	defaultClient := newProviderHTTPClient()
	if opts.OverrideHTTPClient != nil {
		defaultClient = opts.OverrideHTTPClient
	}
	httpClients := make(map[string]*http.Client)
	for _, tmpl := range templates {
		provider := tmpl.Provider
		if provider != "" {
			if _, exists := httpClients[provider]; !exists {
				if opts.OverrideHTTPClient != nil {
					httpClients[provider] = opts.OverrideHTTPClient
				} else {
					httpClients[provider] = newProviderHTTPClient()
				}
			}
		}
	}

	s := &Server{
		opts:              opts,
		router:            router,
		broker:            b,
		ssrfGate:          NewSSRFGate(),
		vault:             opts.Vault,
		httpClients:       httpClients,
		defaultHTTPClient: defaultClient,
		budget:            counter,
		budgetCloser:      budgetCloser,
		actorHashKey:      budget.DeriveActorHashKey(opts.SigningKey),
		policy:            loadedPolicy,
		enforcer:          enforcer,
	}

	// hostOverrideBlockerMiddleware is configured with an empty allowedHosts
	// list. The middleware then enforces only the strong subset of its rules:
	// it blocks X-Forwarded-Host, X-Original-URL, and X-Rewrite-URL headers.
	//
	// The Host header itself is intentionally NOT compared against the
	// provider allowlist. The gateway listens on 127.0.0.1:<port>; that is
	// the Host the client targets. The upstream destination is determined by
	// the request path (router.Match → rt.UpstreamHost), not by the inbound
	// Host header. Mixing the two concepts would reject every legitimate
	// request to the gateway.
	var allowedHosts []string

	mux := http.NewServeMux()
	mux.HandleFunc("GET /health", s.healthHandler)

	// Gateway proxy route (catch-all): wrap gatewayHandler with the security
	// middleware chain. Order matches the request flow: auth-blocker first
	// (reject agent-supplied credentials before any further processing), then
	// host-override blocker (reject X-Forwarded-Host etc.), then the handler
	// itself — which performs SSRF host validation after route matching.
	//
	// SSRFGate cannot run as a pure HTTP middleware because it needs the
	// route-resolved provider ID + upstream host, both of which are produced
	// by router.Match() inside gatewayHandler. The handler calls
	// s.ssrfGate.Validate(rt.Provider, rt.UpstreamHost) before any outbound
	// HTTP call.
	proxy := http.Handler(http.HandlerFunc(s.gatewayHandler))
	proxy = hostOverrideBlockerMiddleware(proxy, allowedHosts)
	proxy = authBlockerMiddleware(proxy, false /* allowSelfAuth */, opts.MaxBody)
	proxy = s.auditReadyMiddleware(proxy)
	mux.Handle("/", proxy)
	if opts.GitHubMint != nil {
		mux.HandleFunc("POST "+MintGitHubPath, s.mintGitHubHandler)
	}
	if opts.Info != nil {
		mux.HandleFunc("GET "+InfoPath, s.infoHandler)
	}

	s.httpSrv = &http.Server{
		Addr:              opts.Bind,
		Handler:           s.allowSourceMiddleware(reserveApprovalPaths(mux), opts.AllowSources),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	return s, nil
}

// rulesWithGatewayUnsupportedFields returns the IDs (or index if ID is
// empty) of every rule with a non-empty Commands or CWDs constraint —
// fields the gateway's policy.Request never populates, so such rules can
// never match gateway traffic. See the New() call site for the full
// rationale (review finding, 2026-08-06).
func rulesWithGatewayUnsupportedFields(rules []policy.Rule) []string {
	var bad []string
	for i, rule := range rules {
		if len(rule.Commands) == 0 && len(rule.CWDs) == 0 {
			continue
		}
		id := rule.ID
		if id == "" {
			id = fmt.Sprintf("rules[%d]", i)
		}
		bad = append(bad, id)
	}
	return bad
}

// Serve starts the HTTP server and blocks until ctx is cancelled.
// Graceful shutdown on ctx cancel.
func (s *Server) Serve(ctx context.Context) error {
	// Start the broker's background eviction goroutine tied to the server lifetime.
	s.broker.Start(ctx)

	errCh := make(chan error, 1)
	go func() {
		var err error
		if s.opts.Listener != nil {
			err = s.httpSrv.Serve(s.opts.Listener)
		} else {
			err = s.httpSrv.ListenAndServe()
		}
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
		close(errCh)
	}()

	select {
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		err := s.httpSrv.Shutdown(shutdownCtx)
		return errors.Join(err, s.closeBudget())
	case err := <-errCh:
		return errors.Join(err, s.closeBudget())
	}
}

// Stop zeros the signing key slice and stops the HTTP server.
func (s *Server) Stop() error {
	// Zero signing key.
	for i := range s.opts.SigningKey {
		s.opts.SigningKey[i] = 0
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return errors.Join(s.httpSrv.Shutdown(ctx), s.closeBudget())
}

// closeBudget flushes and releases the budget counter the server opened. The
// counter outlives the HTTP server's last request, so it closes after it.
func (s *Server) closeBudget() error {
	if s.budgetCloser == nil {
		return nil
	}
	return s.budgetCloser.Close()
}

// Routes returns all compiled routes.
func (s *Server) Routes() []*route.Route {
	return s.router.Routes()
}

// OnVaultLock implements the invariant: when the vault is locked,
// the broker cache is flushed synchronously so that no cached tokens outlive
// the vault lock event. Callers should invoke this whenever they detect that
// the backing vault has been sealed.
func (s *Server) OnVaultLock(ctx context.Context) error {
	return s.broker.OnVaultLock(ctx)
}

// OnVaultUnlock clears the broker's locked flag after the vault is unlocked.
func (s *Server) OnVaultUnlock(ctx context.Context) error {
	return s.broker.OnVaultUnlock(ctx)
}

// healthHandler responds to GET /health with a value-free status.
// No /health/raw endpoint.
func (s *Server) healthHandler(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	fmt.Fprintf(w, `{"status":"ok","version":%q}`, version.String())
}

// isLoopbackBind returns true if the bind address is a loopback address.
// Uses net.SplitHostPort and net.ParseIP to correctly handle IPv4, IPv6, and
// bare host strings without ports.
func isLoopbackBind(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		// addr may not have a port — treat the whole string as the host,
		// stripping brackets for bare IPv6 literals like "[::1]".
		host = strings.TrimPrefix(strings.TrimSuffix(addr, "]"), "[")
		if host == "" {
			host = addr
		}
	}
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// reserveApprovalPaths answers 404 for every path under the former approval
// routes, in any letter case, before routing, so none of them reaches the
// proxy. Approval decisions are made only by `keylatch policy approvals` and `deny`
// on a human's terminal.
func reserveApprovalPaths(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		for _, p := range []string{r.URL.Path, r.URL.EscapedPath()} {
			p = strings.ToLower(p)
			if strings.HasPrefix(p, "/approve") || strings.HasPrefix(p, "/approvals") {
				http.NotFound(w, r)
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}
