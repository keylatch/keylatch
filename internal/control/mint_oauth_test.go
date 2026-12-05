//go:build !windows

package control

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keylatch/keylatch/internal/audit"
	"github.com/keylatch/keylatch/internal/config"
)

const (
	oauthRefreshToken = "oauth-refresh-token-value-0123456789"
	oauthClientSecret = "oauth-client-secret-value-0123456789"
	oauthBoundURL     = "https://api.example.com/v1/files"
	oauthUnboundURL   = "https://other.example.com/v1/files"
)

// oauthStandIn plays a provider's token endpoint. Every refresh issues a new
// access token, numbered from 1.
type oauthStandIn struct {
	mu    sync.Mutex
	n     int
	forms []url.Values
}

func (o *oauthStandIn) issued() int {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.n
}

func (o *oauthStandIn) token(n int) string {
	return fmt.Sprintf("real-oauth-access-token-%03d-0123456789abcdefghij", n)
}

func (o *oauthStandIn) endpoint(t *testing.T) string {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		form, _ := url.ParseQuery(string(raw))
		o.mu.Lock()
		o.n++
		n := o.n
		o.forms = append(o.forms, form)
		o.mu.Unlock()
		_ = json.NewEncoder(w).Encode(map[string]any{"access_token": o.token(n), "expires_in": 3599, "scope": form.Get("scope")})
	}))
	t.Cleanup(srv.Close)
	return srv.URL
}

func oauthPolicy(endpoint string, apiHosts ...string) *config.MintPolicy {
	return &config.MintPolicy{OAuth: &config.OAuthMintPolicy{
		Callers: []string{"human", "host", "service"}, TokenEndpoint: endpoint,
		Scopes: []string{"drive.readonly", "calendar.readonly"}, APIHosts: apiHosts,
	}}
}

func startOAuthDaemon(t *testing.T, mutate ...func(*mintedSpec)) (*mintedFixture, *oauthStandIn) {
	t.Helper()
	st := &oauthStandIn{}
	spec := mintedSpec{
		connection: "oauth-refresh", policy: oauthPolicy(st.endpoint(t), "api.example.com"),
		configFields: map[string]string{"client_id": "client-1"},
		secretFields: map[string]string{"client_secret": oauthClientSecret, "refresh_token": oauthRefreshToken},
		hosts:        []string{"api.example.com"},
	}
	for _, m := range mutate {
		m(&spec)
	}
	return startMintedDaemon(t, spec), st
}

func oauthCase() providerCase {
	return providerCase{
		connection: "oauth-refresh",
		start: func(t *testing.T) (*mintedFixture, standIn) {
			f, st := startOAuthDaemon(t)
			return f, st
		},
		bound: oauthBoundURL, unbound: oauthUnboundURL,
		secrets: func(*mintedFixture) []string { return []string{oauthRefreshToken, oauthClientSecret} },
	}
}

func TestOAuthMintsOnceWithThePoliciesScopes(t *testing.T) {
	f, st := startOAuthDaemon(t)
	run := f.startRun(t, "oauth-refresh")
	got, err := run.get(oauthBoundURL)
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, got.status, got.body)

	require.Equal(t, 1, st.issued())
	form := st.forms[0]
	assert.Equal(t, "refresh_token", form.Get("grant_type"))
	assert.Equal(t, oauthRefreshToken, form.Get("refresh_token"))
	assert.Equal(t, "drive.readonly calendar.readonly", form.Get("scope"), "the token is limited to the policy's scopes")
	assert.Equal(t, 1, f.count(audit.ActionMint, map[string]any{
		"provider": "oauth-refresh", "scope": "scope=calendar.readonly,drive.readonly", "caller_kind": "human",
	}), f.auditJSON())
	requireNoneOf(t, map[string]string{"audit": f.auditJSON()}, st.token(1), oauthRefreshToken, oauthClientSecret)
	assert.Equal(t, 1, f.count(audit.ActionRunDecided, map[string]any{"connection": "oauth-refresh", "hosts": []string{"api.example.com"}}),
		"the decision records the hosts the session is bound to: "+f.auditJSON())
}

func TestOAuthChildHoldsOnlyThePlaceholder(t *testing.T) {
	f, st := startOAuthDaemon(t)
	rep, stdout, stderr := runMintedChild(t, f, "oauth-refresh", "oauth", map[string]string{
		"HELPER_URLS":        oauthBoundURL + " " + oauthUnboundURL,
		"OAUTH_ACCESS_TOKEN": "ambient-token-must-be-replaced",
	})
	real := st.token(1)

	ph := rep.env("OAUTH_ACCESS_TOKEN")
	assert.Contains(t, ph, "klph_")
	assert.GreaterOrEqual(t, len(ph), 40)
	assert.Equal(t, ph, rep.Token)
	assert.NotContains(t, strings.Join(rep.Environ, "\n"), "ambient")
	assert.Empty(t, rep.env("GCE_METADATA_HOST"), "an OAuth run starts no credential endpoint")
	assert.Empty(t, rep.env("IDENTITY_ENDPOINT"))

	require.Len(t, rep.Calls, 2)
	assert.Equal(t, http.StatusOK, rep.Calls[0].Status, rep.Calls[0].Err)
	assert.Equal(t, "Bearer "+ph, rep.Calls[0].Saw)
	assert.Contains(t, rep.Calls[0].Body, ph)
	assert.NotEmpty(t, rep.Calls[1].Err, "a host outside api_hosts is refused")
	assert.Equal(t, []string{"Bearer " + real}, f.api.authSeen())
	assert.Equal(t, 1, st.issued())
	assert.Equal(t, 1, f.count(audit.ActionEgressDenied, map[string]any{"reason": "not_bound"}))

	requireNoneOf(t, map[string]string{
		"stdout": stdout, "stderr": stderr, "environment": strings.Join(rep.Environ, "\n"), "audit": f.auditJSON(),
	}, real, oauthRefreshToken, oauthClientSecret)
	assert.Equal(t, 1, f.count(audit.ActionMint, map[string]any{"reason": "released"}))
	assert.Equal(t, 1, f.count(audit.ActionProxySession, map[string]any{"reason": "run_ended"}))
}

func TestOAuthSwapsAtEgressToBoundHostsOnly(t *testing.T) { runSwapAtEgress(t, oauthCase()) }

func TestOAuthResponsesCarryThePlaceholderNotTheToken(t *testing.T) {
	runMasksResponse(t, oauthCase())
}

func TestOAuthRenewsTheTokenBehindAnUnchangedPlaceholder(t *testing.T) {
	runRenewal(t, oauthCase())
}

func TestOAuthCredentialIsClosedWhenTheRunEnds(t *testing.T) { runEndOfRun(t, oauthCase()) }

func TestOAuthRunIsRefusedByPolicy(t *testing.T) {
	cases := map[string]struct {
		mutate func(*mintedSpec)
		agent  bool
		perms  []string
		want   string
	}{
		"an agent":  {agent: true, want: "agent sessions cannot mint"},
		"no policy": {mutate: func(s *mintedSpec) { s.policy = nil }, want: "no mint.oauth policy"},
		"a caller the policy does not list": {mutate: func(s *mintedSpec) {
			s.policy.OAuth.Callers = []string{"service"}
		}, want: "not allowed to mint"},
		"a scope outside the policy": {perms: []string{"scope=contacts"}, want: "not in the policy's scopes"},
		"no api_hosts":               {mutate: func(s *mintedSpec) { s.policy.OAuth.APIHosts = nil }, want: "api_hosts is required"},
		"an api_hosts entry that names a public suffix": {mutate: func(s *mintedSpec) {
			s.policy.OAuth.APIHosts = []string{"*.com"}
		}, want: "api_hosts"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			var mutate []func(*mintedSpec)
			if tc.mutate != nil {
				mutate = append(mutate, tc.mutate)
			}
			f, st := startOAuthDaemon(t, mutate...)
			if tc.agent {
				f.env["CLAUDECODE"] = "1"
			}
			requireRefused(t, refusedRun(t, f, "oauth-refresh", tc.perms...), tc.want)
			requireNothingMinted(t, f, st)
		})
	}
}

func TestOAuthMisuseSuspendsTheSession(t *testing.T) {
	cases := map[string]struct {
		do    func(r *mintedRun, ph string) (reply, error)
		where string
	}{
		"placeholder in a form body": {
			do: func(r *mintedRun, ph string) (reply, error) {
				return r.do(http.MethodPost, "https://api.example.com/v1/upload", ph, "access_token="+ph)
			},
			where: "body",
		},
		"placeholder in the query": {
			do: func(r *mintedRun, ph string) (reply, error) {
				return r.do(http.MethodGet, oauthBoundURL+"?access_token="+ph, "", "")
			},
			where: "query",
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			f, st := startOAuthDaemon(t)
			run := f.startRun(t, "oauth-refresh")
			ph := run.placeholder()

			got, err := tc.do(run, ph)
			require.NoError(t, err)
			assert.Equal(t, http.StatusForbidden, got.status)
			assert.Contains(t, got.body, "placeholder_misuse")
			assert.True(t, run.session().Suspended())
			assert.Equal(t, 1, f.count(audit.ActionPlaceholderMisuse, map[string]any{"where": tc.where}), f.auditJSON())

			_, err = run.get(oauthBoundURL)
			assert.Error(t, err, "a suspended session serves nothing more")
			assert.Empty(t, f.api.seen(), "the misused request never left")
			assert.Zero(t, st.issued(), "and no token was minted for it")
		})
	}
}

func TestOAuthTokenEndpointRoutesAreRefusedWithoutMinting(t *testing.T) {
	f, st := startOAuthDaemon(t)
	run := f.startRun(t, "oauth-refresh")
	for _, route := range []string{"https://api.example.com/token", "https://api.example.com/oauth2/v4/token"} {
		got, err := run.do(http.MethodPost, route, run.placeholder(), "grant_type=refresh_token")
		require.NoError(t, err)
		assert.Equal(t, http.StatusForbidden, got.status, route)
		assert.Contains(t, got.body, "route_not_allowed")
	}
	assert.Empty(t, f.api.seen())
	assert.Zero(t, st.issued())
	assert.False(t, run.session().Suspended())
}
