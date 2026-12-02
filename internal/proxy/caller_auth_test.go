package proxy

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/keylatch/keylatch/internal/audit"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type mxEmitter struct {
	mu     sync.Mutex
	events []audit.Event
}

func (m *mxEmitter) Emit(_ context.Context, e audit.Event) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.events = append(m.events, e)
	return nil
}

func (m *mxEmitter) reasons() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := []string{}
	for _, e := range m.events {
		out = append(out, e.Extra["reason"].(string))
	}
	return out
}

func testSet(t *testing.T) *GitHubSet {
	t.Helper()
	inj, err := NewGitHubInjector("github.com", []string{"acme/widgets"}, func(context.Context) (string, time.Time, error) {
		return "ghs_unused", time.Now().Add(time.Hour), nil
	})
	require.NoError(t, err)
	set, err := NewGitHubSet(inj)
	require.NoError(t, err)
	return set
}

func TestCallerAuth_RejectsBeforeAnyRoutingDecision(t *testing.T) {
	em := &mxEmitter{}
	srv := &Server{Token: "session-token-value", GitHub: testSet(t), AuditEmitter: em}
	cases := map[string]string{
		"missing":      "",
		"wrong scheme": "Basic session-token-value",
		"wrong token":  "Bearer session-token-valuE",
		"prefix only":  "Bearer ",
	}
	for name, header := range cases {
		for _, method := range []string{http.MethodGet, http.MethodConnect} {
			req := httptest.NewRequest(method, "http://allowed.example/v1", nil)
			req.Host = "allowed.example:443"
			if header != "" {
				req.Header.Set("Proxy-Authorization", header)
			}
			rec := httptest.NewRecorder()
			srv.ServeHTTP(rec, req)
			assert.Equal(t, http.StatusProxyAuthRequired, rec.Code, "%s %s", name, method)
			assert.Equal(t, `Basic realm="keylatch"`, rec.Header().Get("Proxy-Authenticate"), "%s %s", name, method)
			assert.NotContains(t, rec.Body.String(), "host_not_allowed", "unauthenticated callers learn nothing about the hosts served")
		}
	}
	for _, r := range em.reasons() {
		assert.Equal(t, "proxy_caller_unauthenticated", r)
	}

	// The right token proceeds to the normal decisions.
	for _, tc := range []struct{ method, host, code string }{
		{http.MethodConnect, "denied.example:443", "host_not_allowed"},
		{http.MethodGet, "github.com", "cleartext_refused"},
	} {
		req := httptest.NewRequest(tc.method, "http://"+tc.host+"/v1", nil)
		req.Host = tc.host
		req.Header.Set("Proxy-Authorization", "Bearer session-token-value")
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)
		assert.Equal(t, http.StatusForbidden, rec.Code, tc.method)
		assert.JSONEq(t, `{"error":"`+tc.code+`"}`, rec.Body.String(), tc.method)
	}
}

func TestHandleCONNECT_OnlyTheServedHostsOnPort443(t *testing.T) {
	srv := &Server{Token: "tok", GitHub: testSet(t), AuditEmitter: &mxEmitter{}}
	for _, target := range []string{"example.com:443", "github.com:8443", "github.com:80", "140.82.112.3:443", "[::1]:443", "github.com:bad", "", "github.com:443:1"} {
		req := httptest.NewRequest(http.MethodConnect, "http://github.com:443", nil)
		req.Host = target
		req.Header.Set("Proxy-Authorization", "Bearer tok")
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)
		assert.Equal(t, http.StatusForbidden, rec.Code, target)
		assert.JSONEq(t, `{"error":"host_not_allowed"}`, rec.Body.String(), target)
	}
}

func TestHandleCONNECT_RefusesToRelayWithoutACA(t *testing.T) {
	srv := &Server{Token: "tok", GitHub: testSet(t)}
	req := httptest.NewRequest(http.MethodConnect, "http://github.com:443", nil)
	req.Host = "github.com:443"
	req.Header.Set("Proxy-Authorization", "Bearer tok")
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	assert.Equal(t, http.StatusServiceUnavailable, rec.Code)
	assert.JSONEq(t, `{"error":"tunnel_without_ca"}`, rec.Body.String())
}

func TestEnsureToken(t *testing.T) {
	preset := &Server{Token: "fixed"}
	tok, err := preset.EnsureToken()
	require.NoError(t, err)
	assert.Equal(t, "fixed", tok)

	s := &Server{}
	tok, err = s.EnsureToken()
	require.NoError(t, err)
	assert.Regexp(t, `^[0-9a-f]{64}$`, tok)
	again, err := s.EnsureToken()
	require.NoError(t, err)
	assert.Equal(t, tok, again, "token is minted once per server")
}

func TestServe_RefusesNonLoopbackBind(t *testing.T) {
	for _, addr := range []string{"0.0.0.0:0", "10.0.0.1:7879", "example.com:7879"} {
		s := &Server{Addr: addr}
		err := s.Serve(context.Background())
		require.Error(t, err, addr)
		assert.Contains(t, err.Error(), "loopback-only")
		assert.Empty(t, s.Token, "no token is minted for a refused bind")
	}
	for addr, want := range map[string]bool{"localhost:1": true, "[::1]:1": true, "::1": true, "127.0.0.1": true, "[::1]": true, "": false} {
		assert.Equal(t, want, isLoopbackAddr(addr), addr)
	}
}

func TestHandleCONNECT_AuditsALeafThatCannotBeIssued(t *testing.T) {
	dir := t.TempDir()
	ca, err := LoadOrCreateFileCA(filepath.Join(dir, "c.pem"), filepath.Join(dir, "c.key"), []string{"github.com"})
	require.NoError(t, err)
	other, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	ca.key = other // no longer the certificate's key: signing a leaf fails
	em := &mxEmitter{}
	srv := httptest.NewServer(&Server{Token: "tok", GitHub: testSet(t), CA: ca, AuditEmitter: em})
	defer srv.Close()

	raw, err := net.DialTimeout("tcp", strings.TrimPrefix(srv.URL, "http://"), 5*time.Second)
	require.NoError(t, err)
	defer raw.Close()
	_ = raw.SetDeadline(time.Now().Add(5 * time.Second))
	_, err = io.WriteString(raw, "CONNECT github.com:443 HTTP/1.1\r\nHost: github.com:443\r\nProxy-Authorization: Bearer tok\r\n\r\n")
	require.NoError(t, err)
	br := bufio.NewReader(raw)
	line, err := br.ReadString('\n')
	require.NoError(t, err)
	require.Contains(t, line, "200")
	_, _ = br.ReadString('\n')
	tc := tls.Client(raw, &tls.Config{ServerName: "github.com", InsecureSkipVerify: true, MinVersion: tls.VersionTLS12}) //nolint:gosec // the handshake is expected to fail
	require.Error(t, tc.Handshake())
	require.Eventually(t, func() bool { return slices.Contains(em.reasons(), "leaf_unavailable") }, 2*time.Second, 10*time.Millisecond)
}
