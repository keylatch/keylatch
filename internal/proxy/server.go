// Package proxy is the network form of the placeholder runtime: a listener
// that gives a sandbox or VM guest GitHub access without a GitHub token.
//
// The listener terminates CONNECT tunnels to the configured GitHub hosts with
// internal/placeholder's tunnel, checks each request against the
// installation's repositories, and injects a minted installation token that
// never leaves the host. Egress, authority pinning and response masking are
// the placeholder package's.
//
// Security invariants:
//   - Callers authenticate before the listener says anything about hosts.
//   - Only the configured GitHub hosts, on port 443, are tunnelled.
//   - Caller-supplied Authorization headers are replaced, never forwarded.
//   - Upstream connections go only to addresses the listener resolved and
//     checked itself; a redirect goes back to the caller.
//   - The minted token is masked wherever the upstream echoes it.
package proxy

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/keylatch/keylatch/internal/audit"
	"github.com/keylatch/keylatch/internal/egress"
	"github.com/keylatch/keylatch/internal/placeholder"
)

// defaultProxyAddr is the default proxy listen address.
const defaultProxyAddr = "127.0.0.1:7879"

// tlsPort is the only port a tunnel may target.
const tlsPort = "443"

// Server is the GitHub listener. It binds on Addr and serves CONNECT tunnels
// to the GitHub hosts of the installations in GitHub.
type Server struct {
	// Addr is the listen address. Defaults to "127.0.0.1:7879".
	Addr string
	// CA signs the leaf certificates the tunnels present.
	CA *CA
	// AuditEmitter receives audit events. May be nil.
	AuditEmitter audit.Emitter
	// Token is the bearer token callers present in Proxy-Authorization. Serve
	// mints one via EnsureToken if empty.
	//
	// Empty Token with no SessionAuth disables authentication; intended for
	// tests only, since Serve always ensures a token is set.
	Token string
	// SessionAuth, when set, accepts a caller whose presented credential (the
	// Bearer value or the Basic password) it approves: the gateway uses it to
	// accept a gateway session token carrying the proxy capability. It sees
	// the CONNECT request the credential came with.
	SessionAuth func(r *http.Request, presented string) bool
	// DisableStaticToken refuses Token as a credential, so only SessionAuth
	// can admit a caller. Serve then mints no static token, and refuses to
	// start without SessionAuth rather than run open.
	DisableStaticToken bool
	// GitHub holds the installations served: the route and repository checks,
	// the caller's credentials stripped and the minted token injected.
	GitHub *GitHubSet
	// SourceAllowed, when set, is asked about every request's TCP peer
	// address before authentication; false answers 403.
	SourceAllowed func(remoteAddr string) bool
	// AllowNonLoopback permits a non-loopback Addr. It is refused unless
	// SourceAllowed is also set, so the proxy is never open to the network.
	AllowNonLoopback bool
	// PrivateHosts are hosts of the operator's configuration that may resolve
	// to a private address; no request can add one.
	PrivateHosts []string
	// UpstreamTransport replaces the transport for GitHub upstream calls;
	// tests only. The default is placeholder's guarded transport, which
	// resolves names itself and refuses restricted addresses.
	UpstreamTransport http.RoundTripper

	transport     http.RoundTripper
	transportOnce sync.Once
	tokenOnce     sync.Once
	tokenErr      error
	refusalLog    LogLimiter
}

// proxyAuthHeader is the header callers present the proxy token in.
// "Proxy-Authorization" is the RFC 7235 header for authenticating to a
// forward proxy, kept distinct from "Authorization", which callers may
// attempt to set for the upstream and which is replaced before forwarding.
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

// checkCallerAuth validates the presented proxy credential. It returns true
// if the request is authorized.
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
	if presented, ok := strings.CutPrefix(got, "Bearer "); ok {
		return presented, true
	}
	enc, isBasic := strings.CutPrefix(got, "Basic ")
	if !isBasic {
		return "", false
	}
	raw, err := base64.StdEncoding.DecodeString(enc)
	if err != nil {
		return "", false
	}
	_, presented, ok := strings.Cut(string(raw), ":")
	return presented, ok
}

// isLoopbackAddr returns true if addr's host is loopback.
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

// Serve starts the proxy HTTP server on s.Addr and blocks until ctx is
// cancelled, then shuts down gracefully.
//
// The listener injects a live installation token into whatever the caller
// tunnels to the GitHub hosts, so it binds loopback unless the operator has
// also configured a source allowlist.
func (s *Server) Serve(ctx context.Context) error {
	addr := s.Addr
	if addr == "" {
		addr = defaultProxyAddr
	}

	if !isLoopbackAddr(addr) && (!s.AllowNonLoopback || s.SourceAllowed == nil) {
		return fmt.Errorf("proxy: refusing non-loopback bind %q: the CONNECT proxy is loopback-only unless a source allowlist is configured", addr)
	}

	// Mint the caller-auth bearer token before accepting any connections.
	if s.DisableStaticToken {
		if s.SessionAuth == nil {
			return errors.New("proxy: the static caller token is disabled and no session authentication is configured")
		}
	} else if _, err := s.EnsureToken(); err != nil {
		return fmt.Errorf("proxy: %w", err)
	}
	if s.GitHub == nil {
		return errors.New("proxy: no GitHub installation is configured")
	}
	if s.CA == nil {
		return errors.New("proxy: the GitHub injector needs a CA to inspect HTTPS tunnels")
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

// ServeHTTP admits a caller and opens its tunnel. It is exported so tests can
// use httptest.Server.
//
// Source and caller authentication come first, before any decision about
// hosts: an unauthenticated caller must not learn anything about what the
// listener serves (not even "host not allowed" vs "unauthorized").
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
	in, refusal := s.GitHub.Select(callerUser(r))
	if in == nil {
		s.auditDeny(r.Context(), refusal, r.Host)
		s.logSelectionRefusal(refusal, r.Host)
		w.Header().Set("Proxy-Authenticate", `Basic realm="keylatch"`)
		jsonError(w, http.StatusProxyAuthRequired, refusal)
		return
	}
	if r.Method != http.MethodConnect {
		// A credential is never sent in the clear, and a client reaches an
		// HTTPS host through a tunnel.
		s.auditDeny(r.Context(), "cleartext_refused", r.Host)
		jsonError(w, http.StatusForbidden, "cleartext_refused")
		return
	}
	s.handleCONNECT(w, r, in)
}

// handleCONNECT opens a tunnel to a GitHub host of the listener:
//  1. The target (host and port 443) must be one the listener serves.
//  2. TLS is terminated with a leaf for the target; the client's SNI must name it.
//  3. Each request inside must address the tunnel's own authority, and is
//     forwarded with the installation chosen from the CONNECT's credentials.
func (s *Server) handleCONNECT(w http.ResponseWriter, r *http.Request, in *GitHubInjector) {
	host, port, err := egress.NormalizeAuthority(r.Host)
	if err != nil || port != tlsPort || !s.GitHub.IsGitHubHost(host) {
		s.auditDeny(r.Context(), "host_not_allowed_connect", host)
		jsonError(w, http.StatusForbidden, "host_not_allowed")
		return
	}
	// Without a CA the proxy cannot see the requests, so it cannot hold the
	// credential boundary: it refuses rather than relay an opaque tunnel.
	if s.CA == nil {
		s.auditDeny(r.Context(), "tunnel_without_ca", host)
		jsonError(w, http.StatusServiceUnavailable, "tunnel_without_ca")
		return
	}
	tunnel := placeholder.Tunnel{
		Leaf: func(host string) (*tls.Certificate, error) {
			cert, err := s.CA.CertForHost(host)
			if err != nil {
				s.auditDeny(r.Context(), "leaf_unavailable", host)
			}
			return cert, err
		},
		SNIMismatch: func(host, _ string) { s.auditDeny(r.Context(), "authority_mismatch", host) },
	}
	tunnel.Serve(w, host, port, func(w http.ResponseWriter, req *http.Request) {
		if reason := placeholder.Misaddressed(req, host, port); reason != "" {
			s.auditDeny(req.Context(), reason, host)
			placeholder.RefuseMisaddressed(w, reason)
			return
		}
		s.githubForward(w, req, host, in)
	})
}

// upstream returns the transport GitHub is reached through. It dials only
// through the guarded dialer and never follows a redirect: the 3xx goes back
// to the caller, so no credential is replayed to the redirect's target.
func (s *Server) upstream() http.RoundTripper {
	s.transportOnce.Do(func() {
		s.transport = s.UpstreamTransport
		if s.transport == nil {
			t := s.guard().Transport()
			t.ResponseHeaderTimeout = time.Minute
			s.transport = t
		}
	})
	return s.transport
}

// guard is the egress policy of the listener's upstream connections: the
// placeholder guard, opened only for the hosts the operator named.
func (s *Server) guard() placeholder.Upstream {
	return placeholder.Upstream{PrivateHosts: s.PrivateHosts}
}

// auditDeny emits a deny audit event. Safe when AuditEmitter is nil.
func (s *Server) auditDeny(ctx context.Context, reason, host string) {
	if s.AuditEmitter == nil {
		return
	}
	// The request is refused whether or not the refusal could be recorded; the
	// next request that would be served is refused by refuseAudit.
	if err := s.AuditEmitter.Emit(ctx, audit.Event{
		Action:  audit.ActionGatewayCall,
		Outcome: audit.OutcomeDenied,
		Extra: map[string]any{
			"reason": reason,
			"host":   host,
		},
	}); err != nil {
		slog.Error("github proxy could not record a refusal in the audit log", "reason", reason, "error", err)
	}
}

// logSelectionRefusal tells the host why a guest was answered 407 with the
// bare status git shows. The user name the guest sent is not logged: a token
// put in the wrong place would end up there.
func (s *Server) logSelectionRefusal(refusal, host string) {
	if !s.refusalLog.Allow(refusal) {
		return
	}
	if len(host) > 80 {
		host = host[:80] + "..."
	}
	slog.Warn("github proxy refused a caller: "+refusal,
		"reason", refusal,
		"host", host,
		"configured_owners", strings.Join(s.GitHub.Owners(), ","),
		"fix", "the Proxy-Authorization user name must be the GitHub account that owns the repository (http://OWNER:TOKEN@proxy), one of configured_owners")
}

// refuseAudit answers a request that cannot be served because the audit log
// cannot record it.
func (s *Server) refuseAudit(w http.ResponseWriter, err error) {
	slog.Error("github proxy refused a request: the audit log is not available", "error", err)
	jsonError(w, http.StatusServiceUnavailable, "audit_unavailable")
}

func jsonError(w http.ResponseWriter, status int, code string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": code})
}
