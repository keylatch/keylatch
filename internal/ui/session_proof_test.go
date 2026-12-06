package ui

import (
	"io"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keylatch/keylatch/internal/ui/session"
)

const proofHost = "127.0.0.1:7890"

// pageSession is what the signed-in page holds: its cookies and the proof from sessionStorage.
type pageSession struct {
	cookies []*http.Cookie
	proof   string
}

// signInThroughGuard runs the browser bootstrap through the full handler chain.
func signInThroughGuard(t *testing.T, srv *Server) pageSession {
	t.Helper()
	path := strings.TrimPrefix(srv.BootstrapURL(), "http://"+proofHost)
	rec := serve(srv, http.MethodGet, path, proofHost, "")
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	m := regexp.MustCompile(`<meta name="keylatch-proof" content="([0-9a-f]{64})">`).FindStringSubmatch(rec.Body.String())
	require.NotNil(t, m, "the bootstrap page must carry the proof")
	return pageSession{cookies: rec.Result().Cookies(), proof: m[1]}
}

// request builds a request that carries the cookies, and the proof when withProof is set.
func (p pageSession) request(method, path string, withProof bool) *http.Request {
	req := httptest.NewRequest(method, path, strings.NewReader("{}"))
	req.Host = proofHost
	for _, c := range p.cookies {
		req.AddCookie(c)
		if c.Name == "kl_csrf" {
			req.Header.Set("X-CSRF-Token", c.Value)
		}
	}
	if withProof {
		req.Header.Set(session.ProofHeader, p.proof)
	}
	return req
}

func (p pageSession) do(srv *Server, req *http.Request) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	srv.httpSrv.Handler.ServeHTTP(rec, req)
	return rec
}

// authenticatedRoutes are routes behind the session, under /api and /v1.
var authenticatedRoutes = []string{"/api/status", "/api/settings", "/api/approvals", "/api/doctor", "/v1/status", "/v1/backends", "/v1/providers", "/v1/approvals", "/metrics"}

// A dev server on another loopback port receives the session cookie, because
// browsers do not scope cookies by port. Replaying the cookie, with the CSRF
// pair and the right Host, must not be enough.
func TestSessionCookieReplayWithoutProofIsRefused(t *testing.T) {
	t.Parallel()
	srv := newGuardedServer(t, proofHost, false)
	page := signInThroughGuard(t, srv)

	for _, path := range authenticatedRoutes {
		rec := page.do(srv, page.request(http.MethodGet, path, false))
		assert.Equal(t, http.StatusUnauthorized, rec.Code, "GET %s with the cookie alone", path)
		assert.NotEqual(t, http.StatusUnauthorized, page.do(srv, page.request(http.MethodGet, path, true)).Code, "GET %s with the proof", path)
	}
	for _, path := range []string{"/api/settings", "/api/approvals/apv_x/approve"} {
		req := page.request(http.MethodPut, path, false)
		assert.Equal(t, http.StatusUnauthorized, page.do(srv, req).Code, "PUT %s with the cookie and CSRF pair alone", path)
	}
	wrong := page.request(http.MethodGet, "/api/status", false)
	wrong.Header.Set(session.ProofHeader, strings.Repeat("0", len(page.proof)))
	assert.Equal(t, http.StatusUnauthorized, page.do(srv, wrong).Code, "a guessed proof")
}

// A page served from another origin, such as a dev server on another port,
// can make the browser send the cookie but cannot read this origin's
// sessionStorage, so its requests carry no proof.
func TestCrossOriginPageCannotUseTheSession(t *testing.T) {
	t.Parallel()
	srv := newGuardedServer(t, proofHost, false)
	page := signInThroughGuard(t, srv)

	for _, origin := range []string{"http://127.0.0.1:5173", "http://localhost:3000"} {
		get := page.request(http.MethodGet, "/api/status", false)
		get.Header.Set("Origin", origin)
		assert.Equal(t, http.StatusUnauthorized, page.do(srv, get).Code, "GET from %s", origin)

		put := page.request(http.MethodPut, "/api/settings", false)
		put.Header.Set("Origin", origin)
		assert.Equal(t, http.StatusForbidden, page.do(srv, put).Code, "PUT from %s", origin)

		// Even holding the proof, a write from another origin stays refused.
		proved := page.request(http.MethodPut, "/api/settings", true)
		proved.Header.Set("Origin", origin)
		assert.Equal(t, http.StatusForbidden, page.do(srv, proved).Code, "PUT with the proof from %s", origin)
	}
	same := page.request(http.MethodGet, "/api/status", true)
	same.Header.Set("Origin", "http://"+proofHost)
	assert.Equal(t, http.StatusOK, page.do(srv, same).Code, "the app's own origin")
}

// Reloading the page loads / again and keeps sessionStorage, so the same
// proof keeps working for as long as the session lives.
func TestSessionProofSurvivesAReload(t *testing.T) {
	t.Parallel()
	srv := newGuardedServer(t, proofHost, false)
	page := signInThroughGuard(t, srv)

	for range 3 {
		reload := page.do(srv, page.request(http.MethodGet, "/", false))
		require.Equal(t, http.StatusOK, reload.Code)
		assert.Empty(t, reload.Result().Cookies(), "a reload must not replace the session")
		assert.Equal(t, http.StatusOK, page.do(srv, page.request(http.MethodGet, "/api/status", true)).Code)
	}
}

// Only the bootstrap response carries the proof. Nothing that answers to the
// cookie alone may hand it out, or the cookie would be enough after all.
func TestProofIsNeverReturnedAfterBootstrap(t *testing.T) {
	t.Parallel()
	srv := newGuardedServer(t, proofHost, false)
	page := signInThroughGuard(t, srv)

	paths := append([]string{"/", "/index.html", "/api/csrf", "/health", "/v1/health", "/v1/config/experimental", "/__bootstrap", "/__bootstrap.js"}, authenticatedRoutes...)
	for _, withProof := range []bool{false, true} {
		for _, path := range paths {
			rec := page.do(srv, page.request(http.MethodGet, path, withProof))
			assert.NotContains(t, rec.Body.String(), page.proof, "GET %s (proof sent: %v)", path, withProof)
			for name, values := range rec.Header() {
				for _, v := range values {
					assert.NotContains(t, v, page.proof, "GET %s header %s", path, name)
				}
			}
		}
	}
}

func TestBootstrapScriptCarriesNoSecret(t *testing.T) {
	t.Parallel()
	srv := newGuardedServer(t, proofHost, false)
	rec := serve(srv, http.MethodGet, "/__bootstrap.js", proofHost, "")
	require.Equal(t, http.StatusOK, rec.Code)
	assert.Contains(t, rec.Header().Get("Content-Type"), "javascript")
	assert.Contains(t, rec.Body.String(), "sessionStorage.setItem('keylatch.proof'")
	assert.NotRegexp(t, `[0-9a-f]{32}`, rec.Body.String())
}

// Every signed-in route reads at most maxRequestBody, whatever its handler does.
func TestSignedInRoutesBoundTheRequestBody(t *testing.T) {
	t.Parallel()
	srv := newGuardedServer(t, proofHost, false)
	page := signInThroughGuard(t, srv)

	big := `{"approval_ttl_seconds":120,"pad":"` + strings.Repeat("a", maxRequestBody) + `"}`
	req := page.request(http.MethodPut, "/api/settings", true)
	req.Body = io.NopCloser(strings.NewReader(big))
	req.ContentLength = int64(len(big))
	rec := page.do(srv, req)
	assert.GreaterOrEqual(t, rec.Code, 400, "an oversized body must be refused: %d", rec.Code)
	assert.Less(t, rec.Code, 500, "an oversized body is the client's error: %d", rec.Code)
}
