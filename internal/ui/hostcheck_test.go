package ui

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func newGuardedServer(t *testing.T, bind string, external bool) *Server {
	t.Helper()
	srv, err := New(ServerOptions{
		Bind:              bind,
		SigningKey:        make([]byte, 32),
		Scope:             ScopeAdmin,
		AllowExternalBind: external,
		Env:               func(string) string { return "" },
	})
	require.NoError(t, err)
	return srv
}

func serve(srv *Server, method, path, host, origin string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, strings.NewReader(""))
	req.Host = host
	if origin != "" {
		req.Header.Set("Origin", origin)
	}
	rec := httptest.NewRecorder()
	srv.httpSrv.Handler.ServeHTTP(rec, req)
	return rec
}

func TestHostGuard_RefusesForeignHostOnEveryRoute(t *testing.T) {
	t.Parallel()
	srv := newGuardedServer(t, "127.0.0.1:7890", false)
	for _, path := range []string{"/health", "/__bootstrap", "/api/csrf", "/metrics", "/api/status", "/v1/health", "/"} {
		for _, host := range []string{"evil.example", "evil.example:7890", "127.0.0.1.evil.example:7890", "127.0.0.1:1", "127.0.0.1"} {
			rec := serve(srv, http.MethodGet, path, host, "")
			assert.Equal(t, http.StatusMisdirectedRequest, rec.Code, "%s Host %s", path, host)
		}
	}
}

func TestHostGuard_AcceptsLoopbackNames(t *testing.T) {
	t.Parallel()
	srv := newGuardedServer(t, "127.0.0.1:7890", false)
	for _, host := range []string{"127.0.0.1:7890", "localhost:7890", "LOCALHOST:7890", "[::1]:7890"} {
		assert.Equal(t, http.StatusOK, serve(srv, http.MethodGet, "/health", host, "").Code, host)
	}
}

func TestHostGuard_ListenHostAccepted(t *testing.T) {
	t.Parallel()
	srv := newGuardedServer(t, "192.168.1.5:7890", true)
	assert.Equal(t, http.StatusOK, serve(srv, http.MethodGet, "/health", "192.168.1.5:7890", "").Code)
	assert.Equal(t, http.StatusOK, serve(srv, http.MethodGet, "/health", "127.0.0.1:7890", "").Code)
	assert.Equal(t, http.StatusMisdirectedRequest, serve(srv, http.MethodGet, "/health", "192.168.1.6:7890", "").Code)

	named := newGuardedServer(t, "ui.internal:7890", true)
	assert.Equal(t, http.StatusOK, serve(named, http.MethodGet, "/health", "ui.internal:7890", "").Code)
	assert.Equal(t, http.StatusMisdirectedRequest, serve(named, http.MethodGet, "/health", "evil.example:7890", "").Code)
}

func TestHostGuard_WildcardBindAcceptsIPLiteralsOnly(t *testing.T) {
	t.Parallel()
	srv := newGuardedServer(t, "0.0.0.0:7890", true)
	assert.Equal(t, http.StatusOK, serve(srv, http.MethodGet, "/health", "10.1.2.3:7890", "").Code)
	assert.Equal(t, http.StatusOK, serve(srv, http.MethodGet, "/health", "[fd00::1]:7890", "").Code)
	assert.Equal(t, http.StatusMisdirectedRequest, serve(srv, http.MethodGet, "/health", "evil.example:7890", "").Code)
}

func TestHostGuard_CrossOriginWriteForbidden(t *testing.T) {
	t.Parallel()
	srv := newGuardedServer(t, "127.0.0.1:7890", false)
	for _, origin := range []string{"https://evil.example", "http://evil.example:7890", "null", "http://127.0.0.1:1", "tauri://localhost", "file://"} {
		for _, method := range []string{http.MethodPost, http.MethodPut, http.MethodDelete} {
			rec := serve(srv, method, "/api/connections", "127.0.0.1:7890", origin)
			assert.Equal(t, http.StatusForbidden, rec.Code, "%s Origin %s", method, origin)
		}
	}
}

func TestHostGuard_SameOriginAndNativeWritesPass(t *testing.T) {
	t.Parallel()
	srv := newGuardedServer(t, "127.0.0.1:7890", false)
	// The desktop webview loads http://127.0.0.1:<port> and sends it as Origin.
	for _, c := range [][2]string{
		{"127.0.0.1:7890", "http://127.0.0.1:7890"},
		{"localhost:7890", "http://localhost:7890"},
		{"LOCALHOST.:7890", "http://localhost:7890"},
		{"[::1]:7890", "http://[::1]:7890"},
		{"127.0.0.1:7890", ""},
	} {
		rec := serve(srv, http.MethodPost, "/__bootstrap", c[0], c[1])
		assert.NotEqual(t, http.StatusForbidden, rec.Code, "%v", c)
		assert.NotEqual(t, http.StatusMisdirectedRequest, rec.Code, "%v", c)
	}
}

func TestHostGuard_OriginMustEqualRequestHost(t *testing.T) {
	t.Parallel()
	loop := newGuardedServer(t, "127.0.0.1:7890", false)
	// localhost and 127.0.0.1 are both valid hosts but different origins.
	assert.Equal(t, http.StatusForbidden, serve(loop, http.MethodPost, "/__bootstrap", "127.0.0.1:7890", "http://localhost:7890").Code)
	assert.Equal(t, http.StatusForbidden, serve(loop, http.MethodPost, "/__bootstrap", "localhost:7890", "http://127.0.0.1:7890").Code)

	wild := newGuardedServer(t, "0.0.0.0:7890", true)
	assert.Equal(t, http.StatusForbidden, serve(wild, http.MethodPost, "/__bootstrap", "10.1.2.3:7890", "http://10.9.9.9:7890").Code)
	assert.NotEqual(t, http.StatusForbidden, serve(wild, http.MethodPost, "/__bootstrap", "10.1.2.3:7890", "http://10.1.2.3:7890").Code)
}

func TestHostGuard_EmptyHostBindIsWildcard(t *testing.T) {
	t.Parallel()
	srv := newGuardedServer(t, ":7890", true)
	assert.Equal(t, http.StatusOK, serve(srv, http.MethodGet, "/health", "10.1.2.3:7890", "").Code)
	assert.Equal(t, http.StatusOK, serve(srv, http.MethodGet, "/health", "localhost:7890", "").Code)
	assert.Equal(t, http.StatusMisdirectedRequest, serve(srv, http.MethodGet, "/health", "evil.example:7890", "").Code)
}

func TestHostGuard_DefaultPort(t *testing.T) {
	t.Parallel()
	srv := newGuardedServer(t, "127.0.0.1:80", false)
	assert.Equal(t, http.StatusOK, serve(srv, http.MethodGet, "/health", "127.0.0.1", "").Code)
	assert.NotEqual(t, http.StatusForbidden, serve(srv, http.MethodPost, "/__bootstrap", "127.0.0.1", "http://127.0.0.1").Code)
	other := newGuardedServer(t, "127.0.0.1:7890", false)
	assert.Equal(t, http.StatusMisdirectedRequest, serve(other, http.MethodGet, "/health", "127.0.0.1", "").Code)
}

func TestHostGuard_EphemeralPortFailsClosedUntilBound(t *testing.T) {
	t.Parallel()
	srv := newGuardedServer(t, "127.0.0.1:0", false)
	assert.Equal(t, http.StatusMisdirectedRequest, serve(srv, http.MethodGet, "/health", "127.0.0.1:0", "").Code)
	assert.Equal(t, http.StatusMisdirectedRequest, serve(srv, http.MethodGet, "/health", "127.0.0.1:7890", "").Code)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ready := make(chan string, 1)
	done := make(chan error, 1)
	go func() { done <- srv.ServeWithReady(ctx, func(a string) error { ready <- a; return nil }) }()
	addr := <-ready
	_, port, _ := net.SplitHostPort(addr)

	assert.Equal(t, http.StatusOK, serve(srv, http.MethodGet, "/health", "127.0.0.1:"+port, "").Code)
	assert.Equal(t, http.StatusMisdirectedRequest, serve(srv, http.MethodGet, "/health", "127.0.0.1:1", "").Code)
	assert.Equal(t, http.StatusMisdirectedRequest, serve(srv, http.MethodGet, "/health", "evil.example:"+port, "").Code)

	req, err := http.NewRequest(http.MethodGet, "http://"+addr+"/health", nil)
	require.NoError(t, err)
	req.Host = "evil.example:" + port
	req.Close = true
	resp, err := http.DefaultClient.Do(req)
	require.NoError(t, err)
	_ = resp.Body.Close()
	assert.Equal(t, http.StatusMisdirectedRequest, resp.StatusCode)
	resp, err = http.Get("http://" + addr + "/health") //nolint:noctx // local test server
	require.NoError(t, err)
	_ = resp.Body.Close()
	assert.Equal(t, http.StatusOK, resp.StatusCode)

	http.DefaultClient.CloseIdleConnections()
	cancel()
	require.NoError(t, <-done)
}

func TestHostGuard_CrossOriginReadIsNotBlockedByOrigin(t *testing.T) {
	t.Parallel()
	srv := newGuardedServer(t, "127.0.0.1:7890", false)
	assert.Equal(t, http.StatusOK, serve(srv, http.MethodGet, "/health", "127.0.0.1:7890", "https://evil.example").Code)
}

func TestMetrics_RequiresSession(t *testing.T) {
	t.Parallel()
	srv := newGuardedServer(t, "127.0.0.1:7890", false)
	assert.Equal(t, http.StatusUnauthorized, serve(srv, http.MethodGet, "/metrics", "127.0.0.1:7890", "").Code)
}
