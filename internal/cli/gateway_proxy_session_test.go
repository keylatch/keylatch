package cli

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keylatch/keylatch/internal/config"
	"github.com/keylatch/keylatch/internal/gateway/token"
	"github.com/keylatch/keylatch/internal/llmcontext"
	"github.com/keylatch/keylatch/internal/registry"
)

type sessionProxyHarness struct {
	front *httptest.Server
	pool  *x509.CertPool
	key   []byte
	store string
	up    *recordingUpstream
}

// newSessionProxyHarness builds the real GitHub proxy for one installation
// (octo) in front of a fake GitHub; static is proxy_static_token.
func newSessionProxyHarness(t *testing.T, static *bool, staticFile bool) *sessionProxyHarness {
	t.Helper()
	require.NoError(t, registry.InitFromConfig(context.Background(), os.Getenv))
	t.Setenv("KEYLATCH_GATEWAY_DIR", filepath.Join(t.TempDir(), "gw"))
	if staticFile {
		_, err := ensureProxyCallerToken(proxyCallerTokenPath(llmcontext.DefaultLookup))
		require.NoError(t, err)
	}
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(rsaKey)})
	rt, err := registry.Get("github-app")
	require.NoError(t, err)
	gh := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(map[string]any{"token": "ghs_fake_session", "expires_at": time.Now().Add(time.Hour).UTC().Format(time.RFC3339),
			"permissions": body["permissions"], "repositories": []map[string]string{{"full_name": "octo/a"}}})
	}))
	t.Cleanup(gh.Close)
	vault := proxyFakeVault{
		"default/" + rt.Category + "/github-app/config/app_id":            []byte("1"),
		"default/" + rt.Category + "/github-app/config/installation_octo": []byte("42"),
		"default/" + rt.Category + "/github-app/private_key":              keyPEM,
	}
	cfg := loopbackProxyConfig(proxyTestConfig([]string{"octo/a"}, nil))
	if static != nil {
		cfg.Gateway = &config.GatewayConfig{Service: &config.GatewayServiceConfig{ProxyStaticToken: static}}
	}
	h := &sessionProxyHarness{key: make([]byte, 32), store: filepath.Join(t.TempDir(), "tokens.json"), up: &recordingUpstream{}}
	_, _ = rand.Read(h.key)
	srv, err := newGitHubProxy(gitHubProxyParams{
		Connection: "github-app", Listen: "127.0.0.1:17879", Lookup: llmcontext.DefaultLookup,
		Config: cfg, Vault: vault, Audit: &proxyAudit{}, APIBase: gh.URL, Upstream: h.up,
		SigningKey: h.key, TokenStorePath: h.store,
	})
	require.NoError(t, err)
	h.front = httptest.NewServer(http.HandlerFunc(srv.ServeHTTP))
	t.Cleanup(h.front.Close)
	h.pool = x509.NewCertPool()
	require.True(t, h.pool.AppendCertsFromPEM(srv.CA.CertPEM()))
	return h
}

func (h *sessionProxyHarness) mint(t *testing.T, caps ...string) (string, *token.Token) {
	t.Helper()
	j, tok, err := token.Mint(token.TokenSpec{Actor: "devbox", Capabilities: caps, TTL: time.Hour, SigningKey: h.key, StorePath: h.store})
	require.NoError(t, err)
	return j, tok
}

// get clones through the proxy as git would: user = owner, password = credential.
func (h *sessionProxyHarness) get(t *testing.T, user, credential string) int {
	t.Helper()
	pu, _ := url.Parse(h.front.URL)
	pu.User = url.UserPassword(user, credential)
	c := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(pu), TLSClientConfig: &tls.Config{RootCAs: h.pool, MinVersion: tls.VersionTLS12}}}
	resp, err := c.Get("https://github.com/octo/a.git/info/refs?service=git-upload-pack")
	if err != nil {
		// A refused CONNECT surfaces as a transport error naming the status.
		if strings.Contains(err.Error(), "Proxy Authentication Required") {
			return http.StatusProxyAuthRequired
		}
		t.Fatalf("request: %v", err)
	}
	_ = resp.Body.Close()
	return resp.StatusCode
}

func staticTokenFile(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile(proxyCallerTokenPath(llmcontext.DefaultLookup))
	require.NoError(t, err)
	return strings.TrimSpace(string(b))
}

func TestGitHubProxy_AcceptsASessionTokenWithTheProxyCapability(t *testing.T) {
	h := newSessionProxyHarness(t, nil, false)
	good, goodTok := h.mint(t, "github.proxy")
	mintOnly, _ := h.mint(t, "github.mint")

	assert.Equal(t, http.StatusOK, h.get(t, "octo", good), "session token, owner as the proxy user")
	require.Len(t, h.up.auth, 1)
	assert.NotContains(t, h.up.auth[0], good, "the session token never goes upstream")

	assert.Equal(t, http.StatusProxyAuthRequired, h.get(t, "octo", mintOnly), "the capability is required")
	assert.Equal(t, http.StatusProxyAuthRequired, h.get(t, "octo", "not-a-token"))
	assert.Equal(t, http.StatusProxyAuthRequired, h.get(t, "nobody", good), "an unknown owner is still refused")

	require.NoError(t, token.Revoke(goodTok.ID, h.store, h.key))
	assert.Equal(t, http.StatusProxyAuthRequired, h.get(t, "octo", good), "a revoked token is refused")

	_, err := os.Stat(proxyCallerTokenPath(llmcontext.DefaultLookup))
	assert.True(t, os.IsNotExist(err), "a new install never creates the static token file")
}

func TestGitHubProxy_StaticTokenModes(t *testing.T) {
	off, on := false, true

	// Unset, with the file from an earlier install: both credentials work.
	h := newSessionProxyHarness(t, nil, true)
	session, _ := h.mint(t, "github.proxy")
	assert.Equal(t, http.StatusOK, h.get(t, "octo", staticTokenFile(t)))
	assert.Equal(t, http.StatusOK, h.get(t, "octo", session))

	// Explicitly off: the file is ignored.
	h = newSessionProxyHarness(t, &off, true)
	session, _ = h.mint(t, "github.proxy")
	assert.Equal(t, http.StatusProxyAuthRequired, h.get(t, "octo", staticTokenFile(t)))
	assert.Equal(t, http.StatusOK, h.get(t, "octo", session))

	// Explicitly on: created when missing, and session tokens still work.
	h = newSessionProxyHarness(t, &on, false)
	session, _ = h.mint(t, "github.proxy")
	assert.Equal(t, http.StatusOK, h.get(t, "octo", staticTokenFile(t)))
	assert.Equal(t, http.StatusOK, h.get(t, "octo", session))
}

func TestProxyTokenPrint_RefusesWhenTheStaticTokenIsNotInUse(t *testing.T) {
	// The operator config ignores HOME by design, so pin its home too.
	withOperatorHome(t, cbIsolate(t))
	t.Setenv("KEYLATCH_GATEWAY_DIR", filepath.Join(t.TempDir(), "gw"))
	_, _, err := cbRun(t, "proxy", "token", "print")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "--allow github.proxy")
	_, statErr := os.Stat(proxyCallerTokenPath(llmcontext.DefaultLookup))
	assert.True(t, os.IsNotExist(statErr), "printing does not turn the static token back on")
}

func TestGatewayInfo_ReportsProxyCallerAuth(t *testing.T) {
	t.Setenv("KEYLATCH_GATEWAY_DIR", filepath.Join(t.TempDir(), "gw"))
	cfg := proxyTestConfig([]string{"octo/a"}, nil)
	info := buildGatewayInfo(cfg, settingsFromConfig(cfg), llmcontext.DefaultLookup)
	assert.Equal(t, []string{"session"}, info.ProxyCallerAuth)

	on := true
	cfg.Gateway = &config.GatewayConfig{Service: &config.GatewayServiceConfig{ProxyStaticToken: &on}}
	info = buildGatewayInfo(cfg, settingsFromConfig(cfg), llmcontext.DefaultLookup)
	assert.Equal(t, []string{"session", "static"}, info.ProxyCallerAuth)

	none := buildGatewayInfo(config.Config{}, gatewaySettings{}, llmcontext.DefaultLookup)
	assert.Equal(t, []string{}, none.ProxyCallerAuth)
	assert.Contains(t, string(none.json()), `"proxy_caller_auth": []`)
}

func TestGatewayApply_ProxyStaticToken(t *testing.T) {
	home, _ := systemdTestEnv(t)
	installFakeUserManager(t)
	body := strings.Replace(applyExample, `"github_mint": "github-app",`, `"github_mint": "github-app", "proxy_static_token": false,`, 1)
	out, err := runApply(t, body, "-f", "-")
	require.NoError(t, err)
	assert.Contains(t, out, "+ proxy_static_token = false")
	got := loadOperatorCfg(t, home).Gateway.Service.ProxyStaticToken
	require.NotNil(t, got)
	assert.False(t, *got)

	out, err = runApply(t, body, "-f", "-")
	require.NoError(t, err)
	assert.Contains(t, out, "no changes")

	_, err = runGatewayConfig(t, "set", "--proxy-static-token", "auto")
	require.NoError(t, err)
	assert.Nil(t, loadOperatorCfg(t, home).Gateway.Service.ProxyStaticToken)
	_, err = runGatewayConfig(t, "set", "--proxy-static-token", "maybe")
	require.Error(t, err)
}
