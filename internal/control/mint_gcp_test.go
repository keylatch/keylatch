//go:build !windows

package control

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keylatch/keylatch/internal/audit"
	"github.com/keylatch/keylatch/internal/config"
	"github.com/keylatch/keylatch/internal/providermint"
)

const (
	gcpAccount     = "target@p.iam.gserviceaccount.com"
	gcpScopeStore  = "https://www.googleapis.com/auth/devstorage.read_only"
	gcpScopeBigq   = "https://www.googleapis.com/auth/bigquery"
	gcpBoundURL    = "https://storage.googleapis.com/storage/v1/b?project=p"
	gcpUnboundURL  = "https://storage.cloud.google.com/bucket/object"
	gcpSourceToken = "source-access-token-for-impersonation"
)

// gcpStandIn plays Google's token endpoint, IAM Credentials API and tokeninfo
// endpoint. Every impersonation issues a new token, numbered from 1.
type gcpStandIn struct {
	mu         sync.Mutex
	n          int
	scopes     map[string]string
	iamBodies  []map[string]any
	iamPaths   []string
	iamAuth    []string
	tokenForms []url.Values
}

func gcpToken(n int) string { return fmt.Sprintf("real-gcp-access-token-%03d-0123456789abcdefghij", n) }

func (g *gcpStandIn) issued() int {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.n
}

func (g *gcpStandIn) token(n int) string { return gcpToken(n) }

func (g *gcpStandIn) endpoints(t *testing.T) providermint.Endpoints {
	t.Helper()
	g.scopes = map[string]string{}
	tokenSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		form, _ := url.ParseQuery(string(raw))
		g.mu.Lock()
		g.tokenForms = append(g.tokenForms, form)
		g.mu.Unlock()
		_ = json.NewEncoder(w).Encode(map[string]any{"access_token": gcpSourceToken, "expires_in": 3599})
	}))
	iamSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		g.mu.Lock()
		defer g.mu.Unlock()
		if r.URL.Path == "/tokeninfo" {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"scope": g.scopes[r.URL.Query().Get("access_token")], "exp": fmt.Sprint(time.Now().Add(time.Hour).Unix()),
			})
			return
		}
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		g.iamBodies = append(g.iamBodies, body)
		g.iamPaths = append(g.iamPaths, r.URL.EscapedPath())
		g.iamAuth = append(g.iamAuth, r.Header.Get("Authorization"))
		g.n++
		tok := gcpToken(g.n)
		var scopes []string
		for _, s := range body["scope"].([]any) {
			scopes = append(scopes, s.(string))
		}
		g.scopes[tok] = strings.Join(scopes, " ")
		_ = json.NewEncoder(w).Encode(map[string]any{"accessToken": tok, "expireTime": time.Now().Add(time.Hour).UTC().Format(time.RFC3339)})
	}))
	t.Cleanup(tokenSrv.Close)
	t.Cleanup(iamSrv.Close)
	return providermint.Endpoints{GCPToken: tokenSrv.URL, GCPIAM: iamSrv.URL, GCPTokenInfo: iamSrv.URL + "/tokeninfo"}
}

// gcpServiceAccountKey is the stored key of the identity that impersonates the
// target; one RSA key serves every test.
var gcpServiceAccountKey = sync.OnceValue(func() string {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		panic(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		panic(err)
	}
	out, err := json.Marshal(map[string]string{
		"type": "service_account", "client_email": "source@p.iam.gserviceaccount.com",
		"private_key": string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})),
		"token_uri":   "https://stand-in.invalid/token",
	})
	if err != nil {
		panic(err)
	}
	return string(out)
})

func gcpPolicy() *config.MintPolicy {
	return &config.MintPolicy{GCP: &config.GCPMintPolicy{
		Callers: []string{"human", "host", "service"}, ServiceAccount: gcpAccount, Scopes: []string{gcpScopeStore, gcpScopeBigq},
	}}
}

func gcpSpec(t *testing.T, st *gcpStandIn, policy *config.MintPolicy) mintedSpec {
	return mintedSpec{
		connection: "gcp", policy: policy, endpoints: st.endpoints(t),
		secretFields: map[string]string{"service_account_key": gcpServiceAccountKey()},
		hosts:        []string{"storage.googleapis.com", "iam.googleapis.com"},
	}
}

func startGCPDaemon(t *testing.T, mutate ...func(*mintedSpec)) (*mintedFixture, *gcpStandIn) {
	t.Helper()
	st := &gcpStandIn{}
	spec := gcpSpec(t, st, gcpPolicy())
	for _, m := range mutate {
		m(&spec)
	}
	return startMintedDaemon(t, spec), st
}

func gcpCase() providerCase {
	return providerCase{
		connection: "gcp",
		start: func(t *testing.T) (*mintedFixture, standIn) {
			f, st := startGCPDaemon(t)
			return f, st
		},
		bound: gcpBoundURL, unbound: gcpUnboundURL,
		secrets: func(*mintedFixture) []string {
			return []string{gcpServiceAccountKey(), gcpSourceToken, "BEGIN PRIVATE KEY"}
		},
	}
}

func TestGCPMintsOnceWithThePoliciesScopes(t *testing.T) {
	f, st := startGCPDaemon(t)
	run := f.startRun(t, "gcp")
	got, err := run.get(gcpBoundURL)
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, got.status, got.body)

	require.Equal(t, 1, st.issued())
	assert.Equal(t, []string{"Bearer " + gcpSourceToken}, st.iamAuth)
	assert.Contains(t, st.iamPaths[0], gcpAccount+":generateAccessToken")
	assert.Equal(t, []any{gcpScopeStore, gcpScopeBigq}, st.iamBodies[0]["scope"], "the token carries the policy's scopes and no others")
	assert.Equal(t, "3600s", st.iamBodies[0]["lifetime"])
	assert.Equal(t, "urn:ietf:params:oauth:grant-type:jwt-bearer", st.tokenForms[0].Get("grant_type"))

	assert.Equal(t, 1, f.count(audit.ActionMint, nil))
	assert.Equal(t, 1, f.count(audit.ActionMint, map[string]any{
		"provider": "gcp", "scope": "scope=" + gcpScopeBigq + "," + gcpScopeStore, "caller_kind": "human",
	}), "the mint is audited with the granted scopes and no token: %s", f.auditJSON())
}

func TestGCPChildHoldsOnlyThePlaceholder(t *testing.T) {
	f, st := startGCPDaemon(t)
	rep, stdout, stderr := runMintedChild(t, f, "gcp", "gcp", map[string]string{
		"HELPER_URLS":                     gcpBoundURL + " " + gcpUnboundURL,
		"GOOGLE_APPLICATION_CREDENTIALS":  "/ambient/credentials.json",
		"GCE_METADATA_HOST":               "inherited.invalid",
		"CLOUDSDK_AUTH_ACCESS_TOKEN_FILE": "/ambient/token",
		"GOOGLE_OAUTH_ACCESS_TOKEN":       "ambient-token-must-be-replaced",
	})
	real := gcpToken(1)

	ph := rep.env("GOOGLE_OAUTH_ACCESS_TOKEN")
	assert.True(t, strings.HasPrefix(ph, "ya29.klph_"), "the placeholder looks like a Google token: %q", ph)
	assert.GreaterOrEqual(t, len(ph), 120)
	assert.Empty(t, rep.env("GOOGLE_APPLICATION_CREDENTIALS"), "an ambient key file is removed from the child")
	assert.NotContains(t, strings.Join(rep.Environ, "\n"), "ambient")
	host := rep.env("GCE_METADATA_HOST")
	assert.True(t, strings.HasPrefix(host, "127.0.0.1:") && strings.Contains(host, "/klph_"), host)
	assert.True(t, strings.HasPrefix(rep.env("GCE_METADATA_IP"), "127.0.0.1:"))
	assert.Contains(t, rep.env("HTTPS_PROXY"), "127.0.0.1:")
	assert.NotEqual(t, "http://127.0.0.1:1", rep.env("HTTPS_PROXY"), "the caller's proxy is replaced by the session's")

	// every way the child discovers its credential yields the placeholder
	assert.Equal(t, ph, rep.Token, "the metadata endpoint serves the placeholder")
	assert.Contains(t, rep.Discovery["token"], ph)
	assert.Equal(t, ph, rep.File, "so does the token file")
	assert.Contains(t, rep.Discovery["ping"], "Google", "the GCE detection ping is answered")
	assert.True(t, strings.HasPrefix(rep.Discovery["ping"], "200 Google"), rep.Discovery["ping"])

	// the placeholder swapped at egress, and the unbound host refused
	require.Len(t, rep.Calls, 2)
	assert.Equal(t, http.StatusOK, rep.Calls[0].Status, rep.Calls[0].Err)
	assert.Equal(t, "Bearer "+ph, rep.Calls[0].Saw, "the child sees the placeholder in the echoed header")
	assert.Contains(t, rep.Calls[0].Body, ph)
	assert.NotEmpty(t, rep.Calls[1].Err, "an unbound host is refused")
	assert.Equal(t, []string{"Bearer " + real}, f.api.authSeen())
	assert.Equal(t, 1, st.issued(), "the endpoint, the file and the environment cost no mint")
	assert.Equal(t, 1, f.count(audit.ActionEgressDenied, map[string]any{"reason": "not_bound"}))

	requireNoneOf(t, map[string]string{
		"stdout": stdout, "stderr": stderr, "environment": strings.Join(rep.Environ, "\n"), "metadata response": rep.Discovery["token"],
		"ping response": rep.Discovery["ping"], "token file": rep.File, "audit": f.auditJSON(),
	}, real, gcpSourceToken, gcpServiceAccountKey(), "BEGIN PRIVATE KEY")

	assert.Equal(t, 1, f.count(audit.ActionProxySession, map[string]any{"reason": "run_ended"}))
	assert.Equal(t, 1, f.count(audit.ActionMint, map[string]any{"reason": "released"}), "the credential is closed with the run")
	_, err := os.Stat(rep.env("CLOUDSDK_AUTH_ACCESS_TOKEN_FILE"))
	assert.True(t, os.IsNotExist(err), "the token file goes away with the child")
}

func TestGCPSwapsAtEgressToBoundHostsOnly(t *testing.T) { runSwapAtEgress(t, gcpCase()) }

func TestGCPResponsesCarryThePlaceholderNotTheToken(t *testing.T) { runMasksResponse(t, gcpCase()) }

func TestGCPRenewsTheTokenBehindAnUnchangedPlaceholder(t *testing.T) { runRenewal(t, gcpCase()) }

func TestGCPCredentialIsClosedWhenTheRunEnds(t *testing.T) { runEndOfRun(t, gcpCase()) }

func TestGCPRunIsRefusedByPolicy(t *testing.T) {
	cases := map[string]struct {
		mutate func(*mintedSpec)
		agent  bool
		perms  []string
		want   string
	}{
		"an agent":  {agent: true, want: "agent sessions cannot mint"},
		"no policy": {mutate: func(s *mintedSpec) { s.policy = nil }, want: "no mint.gcp policy"},
		"a caller the policy does not list": {mutate: func(s *mintedSpec) {
			s.policy = gcpPolicy()
			s.policy.GCP.Callers = []string{"service"}
		}, want: "not allowed to mint"},
		"a scope outside the policy": {perms: []string{"scope=https://www.googleapis.com/auth/cloud-platform"}, want: "not in the policy's scopes"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			var mutate []func(*mintedSpec)
			if tc.mutate != nil {
				mutate = append(mutate, tc.mutate)
			}
			f, st := startGCPDaemon(t, mutate...)
			if tc.agent {
				f.env["CLAUDECODE"] = "1"
			}
			resp := refusedRun(t, f, "gcp", tc.perms...)
			requireRefused(t, resp, tc.want)
			requireNothingMinted(t, f, st)
		})
	}
}

func TestGCPMisuseSuspendsTheSession(t *testing.T) {
	cases := map[string]struct {
		do    func(r *mintedRun, ph string) (reply, error)
		where string
	}{
		"placeholder in the query": {
			do: func(r *mintedRun, ph string) (reply, error) {
				return r.do(http.MethodGet, gcpBoundURL+"&access_token="+ph, "", "")
			},
			where: "query",
		},
		"placeholder in the body": {
			do: func(r *mintedRun, ph string) (reply, error) {
				return r.do(http.MethodPost, "https://storage.googleapis.com/upload/storage/v1/b", ph, `{"token":"`+ph+`"}`)
			},
			where: "body",
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			f, st := startGCPDaemon(t)
			run := f.startRun(t, "gcp")
			ph := run.placeholder()

			got, err := tc.do(run, ph)
			require.NoError(t, err)
			assert.Equal(t, http.StatusForbidden, got.status)
			assert.Contains(t, got.body, "placeholder_misuse")
			assert.True(t, run.session().Suspended())
			assert.Equal(t, 1, f.count(audit.ActionPlaceholderMisuse, map[string]any{"where": tc.where}), f.auditJSON())

			_, err = run.get(gcpBoundURL)
			assert.Error(t, err, "a suspended session serves nothing more")
			assert.Empty(t, f.api.seen(), "the misused request never left")
			assert.Zero(t, st.issued(), "and no token was minted for it")
		})
	}
}

func TestGCPDenyRouteIsRefusedWithoutMinting(t *testing.T) {
	f, st := startGCPDaemon(t)
	run := f.startRun(t, "gcp")
	for _, route := range []string{
		"https://iam.googleapis.com/v1/projects/p/serviceAccounts/" + gcpAccount + ":generateAccessToken",
		"https://iam.googleapis.com/v1/projects/p/serviceAccounts/" + gcpAccount + "/keys",
	} {
		got, err := run.do(http.MethodPost, route, run.placeholder(), "{}")
		require.NoError(t, err)
		assert.Equal(t, http.StatusForbidden, got.status, route)
		assert.Contains(t, got.body, "route_not_allowed")
	}
	assert.Equal(t, 2, f.count(audit.ActionEgressDenied, map[string]any{"reason": "route_not_allowed"}))
	assert.Empty(t, f.api.seen())
	assert.Zero(t, st.issued(), "a refused route does not cost a mint")
	assert.False(t, run.session().Suspended(), "a denied route is not misuse")

	got, err := run.get(gcpBoundURL)
	require.NoError(t, err)
	assert.Equal(t, http.StatusOK, got.status, "an allowed route still works")
}
