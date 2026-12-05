package cli

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keylatch/keylatch/internal/audit"
	"github.com/keylatch/keylatch/internal/backend"
	"github.com/keylatch/keylatch/internal/config"
	"github.com/keylatch/keylatch/internal/llmcontext"
	"github.com/keylatch/keylatch/internal/registry"
)

type mintRecorder struct {
	err    error
	allow  int // events recorded before err applies
	events []audit.Event
}

func (m *mintRecorder) Emit(_ context.Context, e audit.Event) error {
	if m.err != nil {
		if m.allow == 0 {
			return m.err
		}
		m.allow--
	}
	m.events = append(m.events, e)
	return nil
}

func TestGitHubProxyMintIsRefusedWhenItsRecordCannotBeWritten(t *testing.T) {
	rec := &mintRecorder{}
	inj, err := newInstallationInjector(gitHubProxyParams{Connection: "gh", Audit: rec}, "github.com", "", "", installationResolved{
		Owner: "acme", Repos: []string{"acme/widgets"}, Policy: &config.GitHubAppMintPolicy{},
	})
	require.NoError(t, err)
	require.NotNil(t, inj.OnMint)

	require.NoError(t, inj.OnMint(time.Now().Add(time.Hour), nil))
	require.Len(t, rec.events, 1)
	assert.Equal(t, audit.ActionMint, rec.events[0].Action)

	rec.err = errors.New("disk full")
	assert.Error(t, inj.OnMint(time.Now().Add(time.Hour), nil), "a mint that cannot be recorded must not be used")
}

// cloningVault hands out a copy of each value, as a real store does, because the
// strategy wipes the key it is given and a second mint reads it again.
type cloningVault struct{ proxyFakeVault }

func (v cloningVault) Get(ctx context.Context, path string) ([]byte, backend.Meta, error) {
	b, m, err := v.proxyFakeVault.Get(ctx, path)
	return append([]byte(nil), b...), m, err
}

func TestNewGitHubProxy_RevokesATokenWhoseMintCannotBeRecorded(t *testing.T) {
	require.NoError(t, registry.InitFromConfig(context.Background(), os.Getenv), "the github-app template must be loaded")
	t.Setenv("KEYLATCH_GATEWAY_DIR", filepath.Join(t.TempDir(), "gw"))
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})
	rt, rerr := registry.Get("github-app")
	require.NoError(t, rerr)
	category := rt.Category

	var mu sync.Mutex
	var revokedWith string
	gh := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodDelete && r.URL.Path == "/installation/token" {
			mu.Lock()
			revokedWith = r.Header.Get("Authorization")
			mu.Unlock()
			w.WriteHeader(http.StatusNoContent)
			return
		}
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		var repos []map[string]string
		for _, n := range body["repositories"].([]any) {
			repos = append(repos, map[string]string{"full_name": "octo/" + n.(string)})
		}
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(map[string]any{"token": "ghs_unrecorded", "expires_at": time.Now().Add(time.Hour).UTC().Format(time.RFC3339), "permissions": body["permissions"], "repositories": repos})
	}))
	defer gh.Close()

	vault := proxyFakeVault{
		"default/" + category + "/github-app/config/app_id":            []byte("1"),
		"default/" + category + "/github-app/config/installation_octo": []byte("42"),
		"default/" + category + "/github-app/private_key":              keyPEM,
	}
	rec := &mintRecorder{err: errors.New("disk full")}
	up := &recordingUpstream{}
	keep := true
	cfg := loopbackProxyConfig(proxyTestConfig([]string{"octo/a"}, nil))
	cfg.Gateway = &config.GatewayConfig{Service: &config.GatewayServiceConfig{ProxyStaticToken: &keep}}
	srv, err := newGitHubProxy(gitHubProxyParams{
		Connection: "github-app", Listen: "127.0.0.1:17879", Lookup: llmcontext.DefaultLookup,
		Config: cfg, Vault: cloningVault{vault}, Audit: rec, APIBase: gh.URL, Upstream: up,
	})
	require.NoError(t, err)

	front := httptest.NewServer(http.HandlerFunc(srv.ServeHTTP))
	defer front.Close()
	pool := x509.NewCertPool()
	require.True(t, pool.AppendCertsFromPEM(srv.CA.CertPEM()))
	tokenFile, _ := os.ReadFile(proxyCallerTokenPath(llmcontext.DefaultLookup))
	pu, _ := url.Parse(front.URL)
	pu.User = url.UserPassword("octo", strings.TrimSpace(string(tokenFile)))
	c := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(pu), TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}}}

	resp, err := c.Get("https://github.com/octo/a.git/info/refs?service=git-upload-pack")
	require.NoError(t, err)
	resp.Body.Close()
	assert.Equal(t, http.StatusServiceUnavailable, resp.StatusCode)
	assert.Empty(t, up.auth, "the unrecorded token was not used")
	mu.Lock()
	defer mu.Unlock()
	assert.Equal(t, "Bearer ghs_unrecorded", revokedWith, "GitHub was told to invalidate the unrecorded token")
}
