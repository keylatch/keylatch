package ui

import (
	"context"
	"encoding/json"
	"fmt"
	"html"
	"io"
	"net"
	"net/http"
	"os"
	"runtime"
	"strings"
	"time"

	"github.com/keylatch/keylatch/internal/audit"
	"github.com/keylatch/keylatch/internal/connections"
	"github.com/keylatch/keylatch/internal/gateway/token"
	"github.com/keylatch/keylatch/internal/llmcontext"
	"github.com/keylatch/keylatch/internal/onboardsys"
	"github.com/keylatch/keylatch/internal/ui/api"
	"github.com/keylatch/keylatch/internal/ui/csrf"
	"github.com/keylatch/keylatch/internal/ui/session"
	"github.com/keylatch/keylatch/internal/version"
)

// ServerOptions configures the UI HTTP server.
type ServerOptions struct {
	// Bind is the address to listen on. Must begin with "127.0.0.1:" unless
	// AllowExternalBind is true AND the session is not an LLM session.
	Bind string

	// SigningKey is a 32-byte key used to sign bootstrap tokens.
	SigningKey []byte

	// Scope controls which operations the UI session is permitted to perform.
	Scope UISessionScope

	// Demo enables demo mode — uses stub data and appends "demo" to /api/status.
	Demo bool

	// AllowExternalBind permits binding to non-loopback addresses.
	// Ignored if Env detects an LLM session.
	AllowExternalBind bool

	// Env is the environment lookup (for LLM session detection).
	Env llmcontext.Lookup

	// AuditLogger is optional; if nil, audit events are discarded.
	AuditLogger *audit.Logger

	// Store is the connection store (optional; nil → empty list in demo/test).
	Store connections.Store

	// WizardHandlers provides the /v1/ wizard endpoint handlers (optional; nil → handlers backed by the provider registry and the server's store).
	WizardHandlers *api.WizardHandlers

	// SettingsStore holds server-validated settings (optional; nil → one store for the server's lifetime).
	// approval TTL is server-validated and clamped server-side.
	SettingsStore *api.SettingsStore

	// ApprovalBroker supplies authenticated per-user approvals; nil selects the local broker.
	ApprovalBroker api.ApprovalBroker

	// Onboarding does the machine-level work of the first-run wizard; nil selects
	// one for this machine, built from CLIPath and BrokerPlatform.
	Onboarding api.OnboardingSystem

	// CLIPath returns the keylatch command line program the wizard installs the
	// broker and the agent guards with; nil when the app has none.
	CLIPath func() (string, error)

	// BrokerPlatform is the broker's platform check (brokerd.CheckPlatform); nil
	// counts as supported.
	BrokerPlatform func() error

	// Gateway builds the backend, gateway and session-token routes from the
	// server's environment and connection store; nil leaves them unmounted.
	Gateway func(env llmcontext.Lookup, store connections.Store) GatewayControl
}

// GatewayControl serves backend routes (setup scope up) and gateway and token routes (admin scope up), behind the server's session and CSRF checks.
type GatewayControl interface {
	BackendHandler() http.Handler
	GatewayHandler() http.Handler
}

// Server is the local UI HTTP server.
type Server struct {
	opts    ServerOptions
	session *session.Session
	mux     *http.ServeMux
	httpSrv *http.Server
	Metrics *MetricsCollector
	guard   *hostGuard
	// errors holds the last failure a handler reported, for the status API.
	errors *api.ErrorLog
	// gatewayRunning reports whether the gateway runs; set once the gateway routes are mounted.
	gatewayRunning func() bool
}

// New creates a new UI Server. Returns an error if the bind address is invalid
// or binding to a non-loopback address would be attempted in an LLM session.
func New(opts ServerOptions) (*Server, error) {
	if opts.Env == nil {
		opts.Env = llmcontext.DefaultLookup
	}
	if opts.Bind == "" {
		opts.Bind = "127.0.0.1:7890"
	}

	// Security invariant: never bind to external interfaces in LLM session.
	// Use isLoopbackBind (same logic as gateway) to correctly handle IPv4, IPv6,
	// and localhost — not a simple string prefix check.
	isLLM := llmcontext.IsLLMSession(opts.Env)
	if !isLoopbackBind(opts.Bind) {
		if isLLM {
			return nil, fmt.Errorf("ui: external bind rejected in LLM session")
		}
		if !opts.AllowExternalBind {
			return nil, fmt.Errorf("ui: external bind requires --unsafe-bind-all flag")
		}
	}

	// LLM session ceiling: scope can only be status-only.
	if isLLM && opts.Scope > ScopeStatusOnly {
		opts.Scope = ScopeStatusOnly
	}

	if len(opts.SigningKey) != 32 {
		return nil, fmt.Errorf("ui: signing key must be 32 bytes, got %d", len(opts.SigningKey))
	}

	if !opts.Demo && opts.Store == nil && !isLLM {
		opts.Store = &configuredStore{env: opts.Env}
	}

	sess, err := session.New(opts.SigningKey)
	if err != nil {
		return nil, fmt.Errorf("ui: create session: %w", err)
	}

	srv := &Server{
		opts:    opts,
		session: sess,
		mux:     http.NewServeMux(),
		Metrics: NewMetricsCollector(),
		guard:   newHostGuard(opts.Bind),
		errors:  &api.ErrorLog{},
	}
	token.SetMintHook(func() { srv.Metrics.TokenMintsTotal.Add(1) })
	token.SetRevokeHook(func() { srv.Metrics.TokenRevokesTotal.Add(1) })
	srv.registerRoutes()

	srv.httpSrv = &http.Server{
		Addr:              opts.Bind,
		Handler:           chain(srv.mux, srv.guard.middleware, SecurityHeaders, StrictCSP),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       120 * time.Second,
	}

	return srv, nil
}

// BootstrapURL returns the URL the user (or keylatch ui command) should open
// to initiate the browser session.
func (s *Server) BootstrapURL() string {
	scheme := "http"
	return s.session.URL(fmt.Sprintf("%s://%s", scheme, s.opts.Bind))
}

// MintBootstrapToken is exposed only through the authenticated desktop IPC registry.
func (s *Server) MintBootstrapToken() (string, time.Time, error) {
	return s.session.MintBootstrapToken()
}

// Serve starts the server and blocks until ctx is cancelled, then performs a
// graceful shutdown.
func (s *Server) Serve(ctx context.Context) error {
	return s.ServeWithReady(ctx, nil)
}

// ServeWithReady announces readiness only after the HTTP listener is bound.
func (s *Server) ServeWithReady(ctx context.Context, ready func(address string) error) error {
	ln, err := net.Listen("tcp", s.opts.Bind)
	if err != nil {
		return fmt.Errorf("ui: listen on %s: %w", s.opts.Bind, err)
	}
	return s.ServeListener(ctx, ln, ready)
}

// ServeListener is ServeWithReady on a listener the caller already holds, whose
// address is the server's Bind address. It closes the listener when it returns.
func (s *Server) ServeListener(ctx context.Context, ln net.Listener, ready func(address string) error) error {
	if tcp, ok := ln.Addr().(*net.TCPAddr); ok {
		s.guard.setBoundPort(tcp.Port)
	}
	if ready != nil {
		if err := ready(ln.Addr().String()); err != nil {
			_ = ln.Close()
			return err
		}
	}

	errCh := make(chan error, 1)
	go func() {
		if err := s.httpSrv.Serve(ln); err != nil && err != http.ErrServerClosed {
			errCh <- err
		}
		close(errCh)
	}()

	select {
	case <-ctx.Done():
	case err := <-errCh:
		return err
	}

	shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := s.httpSrv.Shutdown(shutdownCtx); err != nil {
		return fmt.Errorf("ui: shutdown: %w", err)
	}
	return nil
}

// registerRoutes attaches all handlers to the mux.
func (s *Server) registerRoutes() {
	// Liveness probe — value-free, no session required. Returns the
	// running version and a fixed "ok" status. Matches the gateway's
	// /health endpoint contract (no debug info leaked, no values).
	s.mux.HandleFunc("/health", s.handleHealth)
	// Metrics carry request and token counts; they need the session like every other data route.
	s.mux.HandleFunc("/metrics", s.requireSession(s.Metrics.ServeHTTP))

	// Bootstrap exchange: one-time token → HttpOnly cookie, and the session proof in the response body.
	// rate-limited to 5 failed attempts per IP before 429.
	s.mux.HandleFunc("/__bootstrap", withBootstrapRateLimit(defaultRateLimiter, s.handleBootstrap))
	s.mux.HandleFunc("/__bootstrap.js", s.handleBootstrapScript)

	// CSRF token endpoint (GET): issues a fresh CSRF token cookie.
	// rate-limited alongside bootstrap to prevent token enumeration.
	s.mux.HandleFunc("/api/csrf", withBootstrapRateLimit(defaultRateLimiter, s.handleCSRF))

	// Status endpoint (always available, even in LLM scope). From setup scope up it
	// also reports the broker, the gateway and the last error, which the tray shows.
	statusHandler := &api.StatusHandler{
		Scope: s.opts.Scope.String(),
		Demo:  s.opts.Demo,
		Env:   s.opts.Env,
	}
	var onboardingSystem api.OnboardingSystem
	if s.opts.Scope > ScopeStatusOnly && !s.opts.Demo {
		onboardingSystem = s.opts.Onboarding
		if onboardingSystem == nil {
			onboardingSystem = onboardsys.New(s.opts.Env, s.opts.CLIPath, s.opts.BrokerPlatform)
		}
		statusHandler.Errors = s.errors
		statusHandler.Broker = func() api.BrokerStatus {
			return api.BrokerStatus{Installed: onboardingSystem.BrokerInstalled(), Available: onboardingSystem.BrokerPlatformError() == nil}
		}
		statusHandler.Gateway = func() bool { return s.gatewayRunning != nil && s.gatewayRunning() }
	}
	s.mux.HandleFunc("/api/status", s.requireSession(statusHandler.ServeHTTP))

	// LLM-scope ceiling: settings and write endpoints are NOT mounted when scope is ScopeStatusOnly.
	// They return 404 (not 403) to avoid leaking route information to LLM sessions.
	if s.opts.Scope > ScopeStatusOnly {
		// Settings endpoint: approval TTL with server-side clamping.
		// Session required; CSRF required for PUT (mutations).
		settingsHandler := &api.SettingsHandler{Store: s.opts.SettingsStore}
		s.mux.HandleFunc("/api/settings", s.requireSession(csrf.Middleware(settingsHandler).ServeHTTP))

		// Connections (read + write, CSRF-protected).
		connectionsHandler := &api.ConnectionsHandler{
			Store:       s.opts.Store,
			AuditLogger: s.opts.AuditLogger,
		}
		s.mux.HandleFunc("/api/connections", s.requireSession(csrf.Middleware(connectionsHandler).ServeHTTP))

		// Clear all connections — registered before the /api/connections/ catch-all
		// so the mux selects the more specific path first.
		clearHandler := &api.ClearConnectionsHandler{Store: s.opts.Store}
		s.mux.HandleFunc("/api/connections/clear", s.requireSession(csrf.Middleware(clearHandler).ServeHTTP))

		connectionDetailHandler := &api.ConnectionDetailHandler{
			Store:       s.opts.Store,
			AuditLogger: s.opts.AuditLogger,
		}
		connectionDetailHandler.RuntimeTester = &api.RuntimeTestHandler{Store: s.opts.Store}
		s.mux.HandleFunc("/api/connections/", s.requireSession(csrf.Middleware(connectionDetailHandler).ServeHTTP))

		// Password manager detection — session required, no CSRF (read-only).
		s.mux.HandleFunc("/api/password-managers", s.requireSession((&api.PMDetectHandler{}).ServeHTTP))

		// PM browse — session required, no CSRF (read-only).
		s.mux.HandleFunc("/api/pm-browse", s.requireSession((&api.PMBrowseHandler{}).ServeHTTP))

		// Doctor endpoint — per-card health check.
		// Accessible as GET /api/doctor?connection=<provider>&json=true
		s.mux.HandleFunc("/api/doctor", s.requireSession((&api.DoctorHandler{}).ServeHTTP))

		// Runtime doctor (session required). POST /api/connections/{name}/test is
		// served by connectionDetailHandler through its RuntimeTester.
		s.mux.HandleFunc("/api/runtime/doctor/", s.requireSession((&api.DoctorHandler{}).ServeHTTP))

		// Approvals (read + write).
		approvalBroker := s.opts.ApprovalBroker
		if approvalBroker == nil && !s.opts.Demo {
			approvalBroker = &localApprovalBroker{env: s.opts.Env}
		}
		approvalsHandler := &api.ApprovalsHandler{Broker: approvalBroker, CanDecide: ScopeFilter(s.opts.Scope, ScopeAdmin), Errors: s.errors}
		s.mux.HandleFunc("/api/approvals", s.requireSession(approvalsHandler.ServeHTTP))
		s.mux.HandleFunc("/api/approvals/", s.requireSession(csrf.Middleware(approvalsHandler).ServeHTTP))

		// ── /v1/ versioned routes ────────────────────────────────────────────
		// Aliases for existing endpoints.
		s.mux.HandleFunc("/v1/health", s.handleHealth)
		s.mux.HandleFunc("/v1/status", s.requireSession(statusHandler.ServeHTTP))
		s.mux.HandleFunc("/v1/connections", s.requireSession(csrf.Middleware(connectionsHandler).ServeHTTP))

		// Experimental feature flag endpoint — value-free, reads env var only.
		s.mux.HandleFunc("/v1/config/experimental", s.handleExperimental)

		// New wizard and readiness endpoints.
		wizardHandlers := s.opts.WizardHandlers
		if wizardHandlers == nil {
			wizardHandlers = &api.WizardHandlers{}
		}
		// Wire the connection store into WizardHandlers so ConnectHandler and
		// ReadinessHandler have access to persisted credential state.
		if wizardHandlers.Store == nil && s.opts.Store != nil {
			wizardHandlers.Store = s.opts.Store
		}
		s.mux.HandleFunc("/v1/bootstrap", s.requireSession(csrf.Middleware(http.HandlerFunc(wizardHandlers.BootstrapHandler)).ServeHTTP))
		s.mux.HandleFunc("/v1/backends", s.requireSession(wizardHandlers.BackendsHandler))
		s.mux.HandleFunc("/v1/providers", s.requireSession(wizardHandlers.ProvidersHandler))
		s.mux.HandleFunc("/v1/providers/", s.requireSession(wizardHandlers.ProviderDetailHandler))
		s.mux.HandleFunc("/v1/connect", s.requireSession(csrf.Middleware(http.HandlerFunc(wizardHandlers.ConnectHandler)).ServeHTTP))

		// First-run onboarding: session required, CSRF on every write.
		if !s.opts.Demo {
			onboarding := &api.OnboardingHandlers{System: onboardingSystem, Wizard: wizardHandlers, GOOS: runtime.GOOS, Errors: s.errors, CanInstall: ScopeFilter(s.opts.Scope, ScopeAdmin)}
			onboardingRoutes := s.requireSession(api.OnboardingCSRF(onboarding).ServeHTTP)
			s.mux.HandleFunc("/api/onboarding", onboardingRoutes)
			s.mux.HandleFunc("/api/onboarding/", onboardingRoutes)
		}
		s.mux.HandleFunc("/v1/agent/setup", s.requireSession(csrf.Middleware(http.HandlerFunc(wizardHandlers.AgentSetupHandler)).ServeHTTP))
		s.mux.HandleFunc("/v1/health/readiness", s.requireSession(wizardHandlers.ReadinessHandler))
		// /v1/approvals — reuse the existing approvalsHandler logic via a path-rewriting wrapper.
		// ApprovalsHandler dispatches on the /api/approvals prefix; rewrite /v1/ → /api/ before delegating.
		v1ApprovalsHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			r2 := r.Clone(r.Context())
			r2.URL.Path = "/api" + r2.URL.Path[3:] // /v1/approvals... → /api/approvals...
			if r2.URL.RawPath != "" {
				r2.URL.RawPath = "/api" + r2.URL.RawPath[3:]
			}
			approvalsHandler.ServeHTTP(w, r2)
		})
		s.mux.HandleFunc("/v1/approvals", s.requireSession(v1ApprovalsHandler))
		s.mux.HandleFunc("/v1/approvals/", s.requireSession(csrf.Middleware(v1ApprovalsHandler).ServeHTTP))

		s.registerGatewayRoutes()
	}

	// An /api/ or /v1/ path that no route above serves is an unknown API route,
	// not a page, at every scope (and no route information leaks to an LLM
	// session). The SPA fallback must never answer for them.
	s.mux.HandleFunc("/api/", http.NotFound)
	s.mux.HandleFunc("/v1/", http.NotFound)

	// SPA fallback: everything else serves the browser UI.
	s.mux.HandleFunc("/", NewSPAFileServer().ServeHTTP)
}

// registerGatewayRoutes mounts the backend routes for setup sessions and the
// gateway and token routes for sessions that may administer.
func (s *Server) registerGatewayRoutes() {
	if s.opts.Gateway == nil || s.opts.Demo {
		return
	}
	svc := s.opts.Gateway(s.opts.Env, s.opts.Store)
	if r, ok := svc.(interface{ Running() bool }); ok {
		s.gatewayRunning = r.Running
	}
	guard := func(h http.Handler) http.HandlerFunc { return s.requireSession(csrf.Middleware(h).ServeHTTP) }
	backendRoutes := guard(svc.BackendHandler())
	s.mux.HandleFunc("/api/backend", backendRoutes)
	s.mux.HandleFunc("/api/backend/", backendRoutes)
	if ScopeFilter(s.opts.Scope, ScopeAdmin) {
		gatewayRoutes := guard(requireMinting(s.opts.Scope, svc.GatewayHandler()))
		s.mux.HandleFunc("/api/gateway", gatewayRoutes)
		s.mux.HandleFunc("/api/gateway/", gatewayRoutes)
	}
}

// requireMinting answers 404 to token issue unless the session was opened with token-minting scope.
func requireMinting(scope UISessionScope, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost && strings.TrimSuffix(r.URL.Path, "/") == "/api/gateway/tokens" && !ScopeFilter(scope, ScopeTokenMinting) {
			http.NotFound(w, r)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// handleBootstrap exchanges the one-time bootstrap token for a session cookie
// and the session proof. The token is consumed and never appears in any later URL.
func (s *Server) handleBootstrap(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	var creds session.Credentials
	var err error
	switch r.Method {
	case http.MethodGet:
		if r.URL.RawQuery == "" {
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			_, _ = io.WriteString(w, "<!doctype html><html><head><title>Keylatch</title></head><body><p>Connecting to Keylatch…</p></body></html>")
			return
		}
		creds, err = s.session.ConsumeBootstrap(r.URL.Query().Get("b"), r.URL.Query().Get("mac"))
	case http.MethodPost:
		var body struct {
			Token string `json:"token"`
		}
		decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 2048))
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(&body); err != nil {
			http.Error(w, "invalid bootstrap request", http.StatusBadRequest)
			return
		}
		var extra any
		if err := decoder.Decode(&extra); err != io.EOF {
			http.Error(w, "invalid bootstrap request", http.StatusBadRequest)
			return
		}
		creds, err = s.session.ConsumeDesktopBootstrap(body.Token)
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if err != nil {
		http.Error(w, "unauthorized: "+err.Error(), http.StatusUnauthorized)
		return
	}

	// Issue session cookie.
	s.session.SetCookie(w, r, creds.Cookie)

	// Issue CSRF token cookie.
	csrfToken, err := csrf.IssueToken()
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	csrf.SetCookie(w, r, csrfToken)

	// The proof goes only into this response body. The page keeps it in
	// sessionStorage, so it never rides in a cookie, a URL or a referrer.
	if r.Method == http.MethodPost {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]string{"proof": creds.Proof})
		return
	}
	// The page stores the proof and replaces itself with /, so the consumed
	// bootstrap URL leaves the history and the token appears in no later URL.
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = io.WriteString(w, `<!doctype html><html><head><meta charset="utf-8"><meta name="keylatch-proof" content="`+
		html.EscapeString(creds.Proof)+`"><title>Keylatch</title><script src="/__bootstrap.js"></script></head>`+
		`<body><p>Connecting to Keylatch…</p></body></html>`)
}

// bootstrapScript moves the proof from the bootstrap page into sessionStorage,
// then opens the app. It is a file rather than inline script so the strict CSP holds.
const bootstrapScript = `(function () {
  var meta = document.querySelector('meta[name="keylatch-proof"]');
  if (!meta || !meta.content) return;
  try {
    sessionStorage.setItem('keylatch.proof', meta.content);
  } catch (e) {
    document.addEventListener('DOMContentLoaded', function () {
      document.body.textContent = 'This browser does not allow Keylatch to keep its session. Allow site storage for this address, then run keylatch ui again.';
    });
    return;
  } finally {
    meta.parentNode.removeChild(meta);
  }
  window.location.replace('/');
})();
`

// handleBootstrapScript serves bootstrapScript. It carries no secret.
func (s *Server) handleBootstrapScript(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
	_, _ = io.WriteString(w, bootstrapScript)
}

// handleCSRF issues a new CSRF token.
func (s *Server) handleCSRF(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	token, err := csrf.IssueToken()
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	csrf.SetCookie(w, r, token)
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]string{"csrf": token})
}

// maxRequestBody bounds every request body a signed-in route reads. Handlers
// that expect a small body set a tighter limit of their own.
const maxRequestBody = 1 << 20

// requireSession wraps a handler to enforce the session cookie and proof, and
// bounds the request body it may read.
func (s *Server) requireSession(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if err := s.session.ValidateRequest(r); err != nil {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, maxRequestBody)
		h(w, r)
	}
}

// handleExperimental returns {"experimental": bool} based on KEYLATCH_EXPERIMENTAL env var.
// No session required — safe to read without credentials.
//
// NOTE: This handler reads KEYLATCH_EXPERIMENTAL directly instead of calling
// cli.IsExperimentalEnabled(settings). As a result, users who rely solely on
// custom.experimental_gated = true (without also setting KEYLATCH_EXPERIMENTAL=1)
// will see {"experimental": false} from this endpoint. The fix requires threading
// runtime.EffectiveSettings through ServerOptions and into this handler. Tracked
// as a known limitation in docs/experimental.md.
func (s *Server) handleExperimental(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	experimental := os.Getenv("KEYLATCH_EXPERIMENTAL") == "1"
	_ = json.NewEncoder(w).Encode(map[string]bool{"experimental": experimental})
}

// handleHealth returns a value-free liveness response. No authentication
// is required so external probes (kubelet, docker healthcheck, monitoring
// dashboards) can verify the server is alive without provisioning a
// session token. The response intentionally contains only "status" and
// "version" — no host, no scope, no audit counters.
func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	// Use the same shape as the gateway /health endpoint for symmetry.
	_ = json.NewEncoder(w).Encode(map[string]string{
		"status":  "ok",
		"version": version.String(),
	})
}
