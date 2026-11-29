// Package proxy implements the gateway_proxy runtime: a local HTTP/HTTPS
// intercepting proxy that injects provider credentials transparently.
//
// Security invariants:
//   - Hosts not in the profile allowlist receive 403.
//   - Routes not in profile allowlist receive 403.
//   - Caller-supplied Authorization headers are stripped before forwarding.
//   - Provider credentials are fetched from vault per-request; never stored.
package proxy

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/keylatch/keylatch/internal/audit"
	"github.com/keylatch/keylatch/internal/backend"
)

// defaultProxyAddr is the default proxy listen address.
const defaultProxyAddr = "127.0.0.1:7879"

// ProxyVaultReader is the minimal vault interface the proxy needs.
type ProxyVaultReader interface {
	Get(ctx context.Context, path string) ([]byte, backend.Meta, error)
}

// Server is the gateway_proxy local HTTP/HTTPS intercepting proxy.
//
// It binds on Addr, intercepts HTTP requests, strips caller-supplied credentials,
// fetches provider credentials from Vault, and forwards requests to the upstream
// with the correct Authorization header.
//
// For HTTPS, it intercepts CONNECT tunnels, mints a per-host leaf certificate
// signed by the local CA, and presents it to the client.
type Server struct {
	// Addr is the listen address. Defaults to "127.0.0.1:7879".
	Addr string
	// Profile is the proxy security profile describing allowed hosts/routes.
	Profile ProxyProfile
	// Vault provides credential lookups. When nil, an empty credential is used.
	Vault ProxyVaultReader
	// CA is the TLS certificate authority for HTTPS interception.
	CA *tlsCA
	// AuditEmitter receives audit events. May be nil.
	AuditEmitter audit.Emitter
	// Token is the per-session bearer token callers must present (the proxy
	// caller-auth check). Serve() mints one via EnsureToken if empty.
	//
	// Empty Token disables authentication — mirrors the established
	// "empty secret = disabled" pattern used by ui.ServerOptions.IPCSecret
	// (see internal/ui/api receipts handler); intended for tests only, since
	// Serve() always ensures a token is set for any real listener.
	Token string
	// SessionAuth, when set, accepts a caller whose presented credential (the
	// Bearer value or the Basic password) it approves: the gateway uses it to
	// accept a gateway session token carrying the proxy capability. It sees
	// the CONNECT (or plain) request the credential came with.
	SessionAuth func(r *http.Request, presented string) bool
	// DisableStaticToken refuses Token as a credential, so only SessionAuth
	// can admit a caller. Serve then mints no static token, and refuses to
	// start without SessionAuth rather than run open.
	DisableStaticToken bool
	// GitHub, when set, serves the GitHub hosts from the injector: it checks
	// the route and repository, strips the caller's credentials and injects
	// the minted installation token. Profile.Hosts must list its hosts, and
	// CA must be set so HTTPS tunnels can be inspected.
	GitHub *GitHubSet
	// SourceAllowed, when set, is asked about every request's TCP peer
	// address before authentication; false answers 403.
	SourceAllowed func(remoteAddr string) bool
	// AllowNonLoopback permits a non-loopback Addr. It is refused unless
	// SourceAllowed is also set, so the proxy is never open to the network.
	AllowNonLoopback bool
	// UpstreamTransport replaces the transport for GitHub upstream calls; tests only.
	UpstreamTransport http.RoundTripper
	// lookup replaces DNS resolution for the guarded dialer; tests only.
	lookup func(ctx context.Context, network, host string) ([]netip.Addr, error)
	// upstreamRoots replaces the system roots for upstream TLS; tests only.
	upstreamRoots *x509.CertPool
	// client is the shared HTTP client reused across requests (S1: avoids per-request allocation).
	// Initialised lazily via clientOnce.
	client     *http.Client
	clientOnce sync.Once
	ghClient   *http.Client
	ghOnce     sync.Once
	tokenOnce  sync.Once
	tokenErr   error
}

// proxyAuthHeader is the header proxy callers must present the per-session
// bearer token in (the proxy caller-auth check). "Proxy-Authorization" is the RFC 7235 standard
// header for authenticating to a forward/CONNECT proxy — deliberately
// distinct from "Authorization", which callers may legitimately (attempt to)
// set for the *upstream origin* and which this proxy already strips before
// forwarding (see routeHandler). Reusing "Authorization" for proxy-caller
// auth would conflate the two concerns and break that stripping test/guarantee.
const proxyAuthHeader = "Proxy-Authorization"

// EnsureToken lazily mints s.Token (32 random bytes, hex-encoded) if it is
// currently empty, and returns it. Safe for concurrent use. Call this before
// publishing the token to a child process so a concurrent caller can never
// observe an empty/unset token.
func (s *Server) EnsureToken() (string, error) {
	s.tokenOnce.Do(func() {
		if s.Token != "" {
			return
		}
		b := make([]byte, 32)
		if _, err := rand.Read(b); err != nil {
			s.tokenErr = fmt.Errorf("generate caller auth token: %w", err)
			return
		}
		s.Token = hex.EncodeToString(b)
	})
	return s.Token, s.tokenErr
}

// callerUser returns the Basic user name of the proxy credentials, empty for
// Bearer. It does not validate anything; checkCallerAuth does.
func callerUser(r *http.Request) string {
	enc, ok := strings.CutPrefix(r.Header.Get(proxyAuthHeader), "Basic ")
	if !ok {
		return ""
	}
	raw, err := base64.StdEncoding.DecodeString(enc)
	if err != nil {
		return ""
	}
	user, _, _ := strings.Cut(string(raw), ":")
	return user
}

// checkCallerAuth validates the per-session bearer token (the proxy caller-auth
// check — internal/proxy/server.go bound 127.0.0.1:7879 with
// no client auth, so any same-user process could drive credential
// injection). Returns true if the request is authorized.
func (s *Server) checkCallerAuth(r *http.Request) bool {
	if s.Token == "" && s.SessionAuth == nil && !s.DisableStaticToken {
		// Auth disabled — test/demo mode only (see Token doc comment).
		return true
	}
	presented, ok := presentedCredential(r)
	if !ok || presented == "" {
		return false
	}
	if s.Token != "" && !s.DisableStaticToken && subtle.ConstantTimeCompare([]byte(presented), []byte(s.Token)) == 1 {
		return true
	}
	return s.SessionAuth != nil && s.SessionAuth(r, presented)
}

// presentedCredential returns the Bearer value, or the password of Basic
// credentials (curl and git send a proxy URL's credentials as Basic; the
// user name selects the installation and is not part of the credential).
func presentedCredential(r *http.Request) (string, bool) {
	got := r.Header.Get(proxyAuthHeader)
	presented, ok := strings.CutPrefix(got, "Bearer ")
	if !ok {
		// curl and git send a proxy URL's credentials as Basic; the token is
		// the password and the user name is ignored.
		enc, isBasic := strings.CutPrefix(got, "Basic ")
		if !isBasic {
			return "", false
		}
		raw, err := base64.StdEncoding.DecodeString(enc)
		if err != nil {
			return "", false
		}
		_, presented, ok = strings.Cut(string(raw), ":")
		if !ok {
			return "", false
		}
	}
	return presented, true
}

// isLoopbackAddr returns true if addr's host resolves to loopback. Mirrors
// the isLoopbackBind helper in internal/ui and internal/gateway.
func isLoopbackAddr(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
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

// Serve starts the proxy HTTP server on s.Addr and blocks until ctx is cancelled.
// Graceful shutdown on ctx cancel.
//
// Unlike internal/ui and internal/gateway, the CONNECT proxy has no
// --listen/--unsafe-bind-all opt-in and is loopback-only, unconditionally.
// Rationale (docker-server-security hardening pass): the proxy transparently
// injects live provider credentials into whatever host the caller CONNECTs
// to, gated only by a flat host allowlist (Profile.Hosts) — there is no
// per-request, capability-scoped authorization as granular as the gateway's
// minted JWTs. Exposing that control plane to a container's host network
// would multiply the blast radius of a single compromised profile well
// beyond the UI's status surface or the gateway's scoped tokens. The proxy
// caller-auth check (below) mitigates the "any same-user process" risk; it does not
// by itself justify network exposure, so no opt-in is offered here.
func (s *Server) Serve(ctx context.Context) error {
	addr := s.Addr
	if addr == "" {
		addr = defaultProxyAddr
	}

	if !isLoopbackAddr(addr) && (!s.AllowNonLoopback || s.SourceAllowed == nil) {
		return fmt.Errorf("proxy: refusing non-loopback bind %q: the CONNECT proxy is loopback-only unless a source allowlist is configured", addr)
	}
	if s.GitHub != nil && s.CA == nil {
		return errors.New("proxy: the GitHub injector needs a CA to inspect HTTPS tunnels")
	}

	// Mint the per-session caller-auth bearer token before accepting any
	// connections. See checkCallerAuth.
	if s.DisableStaticToken {
		if s.SessionAuth == nil {
			return errors.New("proxy: the static caller token is disabled and no session authentication is configured")
		}
	} else if _, err := s.EnsureToken(); err != nil {
		return fmt.Errorf("proxy: %w", err)
	}

	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return fmt.Errorf("proxy: listen %s: %w", addr, err)
	}

	httpSrv := &http.Server{
		Addr:              addr,
		Handler:           http.HandlerFunc(s.ServeHTTP),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	errCh := make(chan error, 1)
	go func() {
		if err := httpSrv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
		close(errCh)
	}()

	select {
	case <-ctx.Done():
		shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		return httpSrv.Shutdown(shutCtx)
	case err := <-errCh:
		return err
	}
}

// ServeHTTP dispatches requests: CONNECT to handleCONNECT, everything else to
// routeHandler. This method is exported so tests can use httptest.Server.
//
// The proxy caller-auth check is enforced first, before any routing or
// host-allowlist decisions — an unauthenticated caller must not learn
// anything about the profile (not even "host not allowed" vs "unauthorized").
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if s.SourceAllowed != nil && !s.SourceAllowed(r.RemoteAddr) {
		s.auditDeny(r.Context(), "source_not_allowed", "")
		http.Error(w, `{"error":"source_not_allowed"}`, http.StatusForbidden)
		return
	}
	if !s.checkCallerAuth(r) {
		s.auditDeny(r.Context(), "proxy_caller_unauthenticated", r.Host)
		// 407 with a challenge: curl (so git and gh) sends proxy credentials
		// only after the proxy asks for them, never preemptively.
		w.Header().Set("Proxy-Authenticate", `Basic realm="keylatch"`)
		http.Error(w, `{"error":"unauthorized"}`, http.StatusProxyAuthRequired)
		return
	}
	if s.GitHub != nil {
		in, refusal := s.GitHub.Select(callerUser(r))
		if in == nil {
			s.auditDeny(r.Context(), refusal, r.Host)
			w.Header().Set("Proxy-Authenticate", `Basic realm="keylatch"`)
			http.Error(w, `{"error":"`+refusal+`"}`, http.StatusProxyAuthRequired)
			return
		}
		r = r.WithContext(withInstallation(r.Context(), in))
	}
	if r.Method == http.MethodConnect {
		s.handleCONNECT(w, r)
		return
	}
	s.routeHandler(w, r)
}

// routeHandler handles one request, plain or from inside a tunnel:
//  1. The destination (host and port) must be in the profile.
//  2. The caller's Authorization and proxy credentials are dropped.
//  3. The path must be clean and inside an allowed route.
//  4. The credential is read from the vault for this request only and sent
//     over TLS (cleartext only to a loopback address the profile names).
//  5. The response comes back with the credential masked wherever the
//     upstream echoed it, and with the route's masking level applied.
func (s *Server) routeHandler(w http.ResponseWriter, r *http.Request) {
	scheme := r.URL.Scheme
	if scheme == "" {
		scheme = "http"
	}
	defPort := defaultHTTPPort
	if scheme == "https" {
		defPort = defaultTLSPort
	}
	host, port := splitAuthority(r.Host, defPort)

	// Step 1: destination allowlist, host and port.
	if !s.destinationAllowed(host, port, defPort) {
		s.auditDeny(r.Context(), "host_not_allowed", host)
		http.Error(w, `{"error":"host_not_allowed"}`, http.StatusForbidden)
		return
	}

	// Step 1b: early resolution check when the profile asks for it. The
	// guarded dialer checks the address it actually connects to either way.
	if s.Profile.SSRF.ResolveAndVerifyEachRequest {
		if err := s.ssrfCheck(host); err != nil {
			s.auditDeny(r.Context(), "ssrf_denied", host)
			http.Error(w, `{"error":"ssrf_denied"}`, http.StatusForbidden)
			return
		}
	}

	// Step 2: strip caller-supplied Authorization header.
	r.Header.Del("Authorization")

	if s.GitHub != nil && s.GitHub.IsGitHubHost(host) {
		in := installationFrom(r.Context())
		if in == nil {
			jsonError(w, http.StatusProxyAuthRequired, RefusalInstallationRequired)
			return
		}
		s.githubForward(w, r, host, in)
		return
	}

	// Step 3: find matching route — deny if none matches (fail-closed).
	route := s.matchRoute(r)
	if route == nil {
		s.auditDeny(r.Context(), "route_not_allowed", r.URL.Path)
		http.Error(w, `{"error":"route_not_allowed"}`, http.StatusForbidden)
		return
	}

	// Step 4: a credential never travels in cleartext off this machine.
	if scheme != "https" && !s.cleartextAllowed(host) {
		s.auditDeny(r.Context(), "cleartext_refused", host)
		http.Error(w, `{"error":"cleartext_refused"}`, http.StatusForbidden)
		return
	}

	var credValue []byte
	if s.Vault != nil {
		// Extract secret path from route's AuthInjection.Value ({{ secret.<path> }} syntax).
		secretPath := parseSecretRef(route.AuthInjection.Value)
		if secretPath != "" {
			val, _, err := s.Vault.Get(r.Context(), secretPath)
			if err != nil {
				http.Error(w, `{"error":"credential_unavailable"}`, http.StatusServiceUnavailable)
				return
			}
			credValue = val
			defer zeroProxyBytes(credValue)
		}
	}

	upstreamURL := *r.URL
	upstreamURL.Scheme, upstreamURL.Host, upstreamURL.User = scheme, joinAuthority(host, port, defPort), nil
	upstreamReq, err := http.NewRequestWithContext(r.Context(), r.Method, upstreamURL.String(), r.Body)
	if err != nil {
		http.Error(w, `{"error":"upstream_build_error"}`, http.StatusInternalServerError)
		return
	}
	upstreamReq.ContentLength = r.ContentLength

	listed := connectionListed(r.Header)
	for k, vv := range r.Header {
		lower := strings.ToLower(k)
		// proxy-authorization carries our own caller credential and must
		// never reach the upstream. accept-encoding is dropped so the
		// transport negotiates compression itself and the body can be
		// scrubbed in the clear.
		if lower == "authorization" || lower == "proxy-authorization" || lower == "accept-encoding" ||
			hopHeaders[lower] || listed[lower] || strings.HasPrefix(lower, "x-keylatch-") {
			continue
		}
		for _, v := range vv {
			upstreamReq.Header.Add(k, v)
		}
	}

	var echoes []string
	if len(credValue) > 0 {
		injectProxyCred(upstreamReq, route.AuthInjection, credValue)
		echoes = append(echoes, string(credValue))
		if route.AuthInjection.Placement == "basic" {
			echoes = append(echoes, route.AuthInjection.Name+":"+string(credValue))
		}
	}

	resp, err := s.httpClient().Do(upstreamReq) //nolint:gosec // destination checked above and by the guarded dialer
	if err != nil {
		if errors.Is(err, errDestinationRefused) {
			s.auditDeny(r.Context(), "destination_refused", host)
			http.Error(w, `{"error":"destination_refused"}`, http.StatusForbidden)
			return
		}
		http.Error(w, `{"error":"upstream_error"}`, http.StatusServiceUnavailable)
		return
	}
	defer resp.Body.Close()

	writeUpstreamResponse(w, resp, route.Masking, echoMatcher(echoes...))
}

// handleCONNECT handles HTTPS CONNECT tunneling:
//  1. The tunnel target (host and port) must be in the profile.
//  2. Hijack the connection and acknowledge the CONNECT.
//  3. Terminate TLS with a leaf for the target; the client's SNI must name
//     the target.
//  4. Serve each request on the tunnel through routeHandler, refusing any
//     whose Host is not the tunnel's own authority.
func (s *Server) handleCONNECT(w http.ResponseWriter, r *http.Request) {
	host, port := splitAuthority(r.Host, defaultTLSPort)

	if !s.destinationAllowed(host, port, defaultTLSPort) {
		s.auditDeny(r.Context(), "host_not_allowed_connect", host)
		http.Error(w, `{"error":"host_not_allowed"}`, http.StatusForbidden)
		return
	}

	if s.Profile.SSRF.ResolveAndVerifyEachRequest {
		if err := s.ssrfCheck(host); err != nil {
			s.auditDeny(r.Context(), "ssrf_denied", host)
			http.Error(w, `{"error":"ssrf_denied"}`, http.StatusForbidden)
			return
		}
	}

	// Without a CA the proxy cannot see the requests, so it cannot hold the
	// credential boundary: it refuses rather than relay an opaque tunnel.
	if s.CA == nil {
		s.auditDeny(r.Context(), "tunnel_without_ca", host)
		jsonError(w, http.StatusServiceUnavailable, "tunnel_without_ca")
		return
	}
	cert, certErr := s.CA.CertForHost(host)
	if certErr != nil {
		s.auditDeny(r.Context(), "leaf_unavailable", host)
		jsonError(w, http.StatusServiceUnavailable, "leaf_unavailable")
		return
	}
	tlsConfig := &tls.Config{
		Certificates: []tls.Certificate{*cert},
		MinVersion:   tls.VersionTLS12,
	}

	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, `{"error":"hijack_not_supported"}`, http.StatusInternalServerError)
		return
	}
	conn, brw, err := hj.Hijack()
	if err != nil {
		return
	}
	defer func() { _ = conn.Close() }()

	if _, err := fmt.Fprintf(conn, "HTTP/1.1 200 Connection established\r\n\r\n"); err != nil {
		return
	}

	// Flush any buffered bytes from the hijacked connection, then wrap in TLS.
	if n := brw.Reader.Buffered(); n > 0 {
		buf := make([]byte, n)
		_, _ = brw.Read(buf) // buffered pre-read bytes are consumed; TLS handshake follows
	}

	tlsConn := tls.Server(conn, tlsConfig)
	if err := tlsConn.Handshake(); err != nil {
		return
	}
	defer func() { _ = tlsConn.Close() }()
	if sni := tlsConn.ConnectionState().ServerName; sni != "" {
		if sniHost, _ := splitAuthority(sni, ""); sniHost != host {
			s.auditDeny(r.Context(), "authority_mismatch", host)
			return
		}
	}

	// Serve every request on the tunnel (git makes several per operation,
	// keep-alive, streamed bodies) through routeHandler.
	target := joinAuthority(host, port, defaultTLSPort)
	selected := installationFrom(r.Context())
	tunnel := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			// A request inside the tunnel may only address the tunnel's own
			// authority: its Host (and an absolute-form target) must name
			// the CONNECT host and port.
			if req.URL.IsAbs() || req.URL.Host != "" {
				s.auditDeny(req.Context(), "absolute_target_in_tunnel", host)
				jsonError(w, http.StatusBadRequest, "absolute_target_in_tunnel")
				return
			}
			if h, p := splitAuthority(req.Host, defaultTLSPort); h != host || p != port {
				s.auditDeny(req.Context(), "authority_mismatch", h)
				jsonError(w, http.StatusMisdirectedRequest, "authority_mismatch")
				return
			}
			req.URL.Scheme = "https"
			req.URL.Host = target
			req.Host = target
			// The installation was chosen from the CONNECT's credentials;
			// requests inside the tunnel carry none of their own.
			s.routeHandler(w, req.WithContext(withInstallation(req.Context(), selected)))
		}),
		ReadHeaderTimeout: 30 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
	_ = tunnel.Serve(newOneConnListener(tlsConn))
}

// hostAllowed returns true if host, on any port, is in the Profile's Hosts
// allowlist. Requests are checked with destinationAllowed, which also
// matches the port; this is kept for callers that only know a host.
// An empty allowlist denies all (fail-closed).
func (s *Server) hostAllowed(host string) bool {
	host, _ = splitAuthority(host, "")
	for _, allowed := range s.Profile.Hosts {
		if bare, _ := splitAuthority(allowed, ""); bare == host {
			return true
		}
	}
	return false
}

// matchRoute returns the first ProxyRoute matching the request method and
// path. The path must be clean and fall under the route on a segment
// boundary: /v1/chat matches /v1/chat and /v1/chat/x, never /v1/chatx or
// /v1/chat/../admin. Returns nil when no route matches (fail-closed).
func (s *Server) matchRoute(r *http.Request) *ProxyRoute {
	for i := range s.Profile.Routes {
		route := &s.Profile.Routes[i]
		if (route.Method == "" || route.Method == r.Method) &&
			pathWithin(r.URL.Path, r.URL.RawPath, route.Path) {
			return route
		}
	}
	return nil
}

// auditDeny emits a deny audit event. Safe when AuditEmitter is nil.
func (s *Server) auditDeny(ctx context.Context, reason, host string) {
	if s.AuditEmitter == nil {
		return
	}
	ev := audit.Event{
		Action:  audit.ActionGatewayCall,
		Outcome: audit.OutcomeDenied,
		Extra: map[string]any{
			"reason": reason,
			"host":   host,
		},
	}
	_ = s.AuditEmitter.Emit(ctx, ev)
}

// parseSecretRef extracts the vault path from {{ secret.<path> }} template syntax.
// Returns "" if the value is not a secret template.
func parseSecretRef(value string) string {
	value = strings.TrimSpace(value)
	if !strings.HasPrefix(value, "{{") || !strings.HasSuffix(value, "}}") {
		return ""
	}
	inner := strings.TrimSpace(value[2 : len(value)-2])
	if !strings.HasPrefix(inner, "secret.") {
		return ""
	}
	return strings.TrimPrefix(inner, "secret.")
}

// injectProxyCred injects the credential into the request based on AuthInjection.
func injectProxyCred(req *http.Request, ai AuthInjection, cred []byte) {
	credStr := string(cred)
	switch ai.Placement {
	case "header":
		req.Header.Set(ai.Name, credStr)
	case "query":
		q := req.URL.Query()
		q.Set(ai.Name, credStr)
		req.URL.RawQuery = q.Encode()
	case "basic":
		req.SetBasicAuth(ai.Name, credStr)
	default:
		// Default: Bearer header.
		req.Header.Set("Authorization", "Bearer "+credStr)
	}
}

// zeroProxyBytes overwrites a byte slice with zeros.
func zeroProxyBytes(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

// bridgeTCP copies data from src to dst until EOF.
func bridgeTCP(dst net.Conn, src net.Conn) {
	buf := make([]byte, 32*1024)
	for {
		n, err := src.Read(buf)
		if n > 0 {
			dst.Write(buf[:n]) //nolint:errcheck
		}
		if err != nil {
			break
		}
	}
}

// httpClient returns the shared HTTP client, initialising it lazily on first call.
// Reusing a single client allows connection pooling across requests (S1).
// It dials only through guardedDial, never through another proxy, and never
// follows a redirect: the 3xx goes back to the caller so the next request
// is checked against the profile like any other and no credential is
// replayed to the redirect's target.
func (s *Server) httpClient() *http.Client {
	s.clientOnce.Do(func() {
		s.client = &http.Client{
			Transport: &http.Transport{
				Proxy:                 nil,
				DialContext:           s.guardedDial,
				TLSClientConfig:       &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: s.upstreamRoots},
				ForceAttemptHTTP2:     true,
				ResponseHeaderTimeout: 60 * time.Second,
				IdleConnTimeout:       90 * time.Second,
			},
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		}
	})
	return s.client
}

// ssrfCheck resolves host and refuses it when any answer is in a denied
// range the profile does not name (see resolveVetted).
func (s *Server) ssrfCheck(host string) error {
	_, err := s.resolveVetted(context.Background(), host)
	return err
}
