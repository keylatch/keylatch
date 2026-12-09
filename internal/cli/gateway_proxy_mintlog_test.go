package cli

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
	"time"

	"github.com/keylatch/keylatch/internal/proxy"
	"github.com/keylatch/keylatch/internal/registry"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestProxyMintFailuresAreLoggedOnTheHostWithoutValues(t *testing.T) {
	require.NoError(t, registry.InitFromConfig(context.Background(), os.Getenv))
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})
	rt, err := registry.Get("github-app")
	require.NoError(t, err)
	fullVault := func() proxyFakeVault {
		return proxyFakeVault{
			"default/" + rt.Category + "/github-app/config/app_id":            []byte("1"),
			"default/" + rt.Category + "/github-app/config/installation_octo": []byte("42"),
			"default/" + rt.Category + "/github-app/private_key":              bytes.Clone(keyPEM),
		}
	}
	res, err := proxyGitHubSettings(proxyTestConfig([]string{"octo/a", "octo/missing"}, nil), "github-app", proxyTestListen)
	require.NoError(t, err)
	inst := res.Installations[0]

	const githubBody = "SECRET-GITHUB-BODY-ghs_leak"
	cases := []struct {
		name   string
		vault  proxyFakeVault
		status int
		reply  func(w http.ResponseWriter, r *http.Request)
		want   []string
	}{
		{name: "key unreadable", vault: proxyFakeVault{}, want: []string{"cause=key_unreadable", "keylatch connection test github-app"}},
		{name: "422 names the repository problem", vault: fullVault(), status: 422, want: []string{"cause=github_refused", "http_status=422", "does not exist or the App is not installed on it"}},
		{name: "401", vault: fullVault(), status: 401, want: []string{"http_status=401", "private key"}},
		{name: "404", vault: fullVault(), status: 404, want: []string{"http_status=404", "installation id"}},
		{name: "reply mismatch", vault: fullVault(), reply: func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]any{"token": "ghs_leak", "expires_at": time.Now().Add(time.Hour).UTC().Format(time.RFC3339),
				"permissions": map[string]string{"contents": "write"}, "repositories": []map[string]string{{"full_name": "octo/a"}}})
		}, want: []string{"cause=reply_mismatch", "revoked"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var logs bytes.Buffer
			prev := slog.Default()
			slog.SetDefault(slog.New(slog.NewTextHandler(&logs, nil)))
			t.Cleanup(func() { slog.SetDefault(prev) })
			mintLog = proxy.LogLimiter{}

			gh := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method == http.MethodDelete {
					w.WriteHeader(http.StatusNoContent)
					return
				}
				if tc.reply != nil {
					tc.reply(w, r)
					return
				}
				w.WriteHeader(tc.status)
				_, _ = w.Write([]byte(githubBody))
			}))
			defer gh.Close()
			inj, err := newInstallationInjector(gitHubProxyParams{Connection: "github-app", Vault: tc.vault}.withAPI(gh.URL), "github.com", gh.URL, rt.Category, inst)
			require.NoError(t, err)

			for range 3 {
				_, terr := inj.Token(context.Background())
				require.Error(t, terr)
				assert.NotContains(t, terr.Error(), githubBody, "what the guest path sees stays generic")
			}
			out := logs.String()
			for _, w := range append(tc.want, "owner=octo", "connection=github-app", "octo/a,octo/missing") {
				assert.Contains(t, out, w)
			}
			for _, leak := range []string{githubBody, "ghs_leak", "BEGIN RSA", "op://"} {
				assert.NotContains(t, out, leak)
			}
			assert.Equal(t, 1, bytes.Count(logs.Bytes(), []byte("level=ERROR")), "one line per cause and installation, however often it fails")
		})
	}
}

func (p gitHubProxyParams) withAPI(base string) gitHubProxyParams {
	p.APIBase = base
	return p
}
