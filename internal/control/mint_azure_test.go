//go:build !windows

package control

import (
	"encoding/base64"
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
	"github.com/keylatch/keylatch/internal/providermint"
)

const (
	azureResource     = "https://management.azure.com/"
	azureClientSecret = "azure-client-secret-value-0123456789"
	azureBoundURL     = "https://management.azure.com/subscriptions?api-version=2022-12-01"
	azureUnboundURL   = "https://graph.microsoft.com/v1.0/me"
)

// azureStandIn plays Entra ID's token endpoint for one resource. Every
// client-credentials request issues a new token, numbered from 1.
type azureStandIn struct {
	resource string

	mu    sync.Mutex
	n     int
	forms []url.Values
	paths []string
}

func (a *azureStandIn) issued() int {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.n
}

// token is a JWT whose audience is the resource, as Entra ID issues them; the
// jti makes each one distinct.
func (a *azureStandIn) token(n int) string {
	enc := base64.RawURLEncoding.EncodeToString
	claims, _ := json.Marshal(map[string]any{"aud": strings.TrimRight(a.resource, "/"), "jti": fmt.Sprintf("real-azure-token-%03d", n)})
	return enc([]byte(`{"alg":"none"}`)) + "." + enc(claims) + "." + enc([]byte(fmt.Sprintf("signature-%03d-0123456789abcdefghij", n)))
}

func (a *azureStandIn) authority(t *testing.T) string {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		form, _ := url.ParseQuery(string(raw))
		a.mu.Lock()
		a.n++
		n := a.n
		a.forms = append(a.forms, form)
		a.paths = append(a.paths, r.URL.Path)
		a.mu.Unlock()
		_ = json.NewEncoder(w).Encode(map[string]any{"access_token": a.token(n), "expires_in": 3599})
	}))
	t.Cleanup(srv.Close)
	return srv.URL
}

func azurePolicy(resource string, apiHosts ...string) *config.MintPolicy {
	return &config.MintPolicy{Azure: &config.AzureMintPolicy{
		Callers: []string{"human", "host", "service"}, Resource: resource, APIHosts: apiHosts,
	}}
}

func azureSpec(t *testing.T, st *azureStandIn, policy *config.MintPolicy, hosts ...string) mintedSpec {
	return mintedSpec{
		connection: "azure", policy: policy,
		endpoints:    providermint.Endpoints{AzureAuthority: st.authority(t)},
		configFields: map[string]string{"tenant_id": "tenant-1", "client_id": "client-1"},
		secretFields: map[string]string{"client_secret": azureClientSecret},
		hosts:        hosts,
	}
}

func startAzureDaemon(t *testing.T, resource string, mutate ...func(*mintedSpec)) (*mintedFixture, *azureStandIn) {
	t.Helper()
	st := &azureStandIn{resource: resource}
	spec := azureSpec(t, st, azurePolicy(resource), "management.azure.com", "graph.microsoft.com")
	for _, m := range mutate {
		m(&spec)
	}
	return startMintedDaemon(t, spec), st
}

func azureCase() providerCase {
	return providerCase{
		connection: "azure",
		start: func(t *testing.T) (*mintedFixture, standIn) {
			f, st := startAzureDaemon(t, azureResource)
			return f, st
		},
		bound: azureBoundURL, unbound: azureUnboundURL,
		secrets: func(*mintedFixture) []string { return []string{azureClientSecret} },
	}
}

func TestAzureMintsOnceForThePoliciesResource(t *testing.T) {
	f, st := startAzureDaemon(t, azureResource)
	run := f.startRun(t, "azure")
	got, err := run.get(azureBoundURL)
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, got.status, got.body)

	require.Equal(t, 1, st.issued())
	assert.Equal(t, []string{"/tenant-1/oauth2/v2.0/token"}, st.paths)
	assert.Equal(t, "https://management.azure.com/.default", st.forms[0].Get("scope"), "the token is for the policy's resource and no other")
	assert.Equal(t, "client_credentials", st.forms[0].Get("grant_type"))
	assert.Equal(t, "client-1", st.forms[0].Get("client_id"))
	assert.Equal(t, 1, f.count(audit.ActionMint, map[string]any{"provider": "azure", "scope": "resource=" + azureResource, "caller_kind": "human"}), f.auditJSON())
	requireNoneOf(t, map[string]string{"audit": f.auditJSON()}, st.token(1), azureClientSecret)
}

func TestAzureChildHoldsOnlyThePlaceholder(t *testing.T) {
	f, st := startAzureDaemon(t, azureResource)
	rep, stdout, stderr := runMintedChild(t, f, "azure", "azure", map[string]string{
		"HELPER_URLS":       azureBoundURL + " " + azureUnboundURL,
		"HELPER_RESOURCE":   azureResource,
		"IDENTITY_ENDPOINT": "http://inherited.invalid/token",
		"IDENTITY_HEADER":   "ambient-identity-header",
		"MSI_ENDPOINT":      "http://ambient.invalid/msi",
		"MSI_SECRET":        "ambient-msi-secret",
	})
	real := st.token(1)

	endpoint := rep.env("IDENTITY_ENDPOINT")
	assert.True(t, strings.HasPrefix(endpoint, "http://127.0.0.1:") && strings.HasSuffix(endpoint, "/metadata/identity/oauth2/token"), endpoint)
	assert.NotEmpty(t, rep.env("IDENTITY_HEADER"))
	assert.NotContains(t, strings.Join(rep.Environ, "\n"), "ambient", "an ambient identity endpoint or secret is removed from the child")
	assert.Empty(t, rep.env("MSI_ENDPOINT"))
	assert.Empty(t, rep.env("MSI_SECRET"))

	// the identity endpoint answers the way App Service does, with the placeholder
	ph := rep.Token
	assert.Contains(t, ph, "klph_")
	assert.GreaterOrEqual(t, len(ph), 40)
	answer := rep.Discovery["token"]
	assert.True(t, strings.HasPrefix(answer, "200 "), answer)
	assert.Contains(t, answer, `"token_type":"Bearer"`)
	assert.Contains(t, answer, `"resource":"`+azureResource+`"`)

	require.Len(t, rep.Calls, 2)
	assert.Equal(t, http.StatusOK, rep.Calls[0].Status, rep.Calls[0].Err)
	assert.Equal(t, "Bearer "+ph, rep.Calls[0].Saw)
	assert.NotEmpty(t, rep.Calls[1].Err, "a host outside the resource is refused")
	assert.Equal(t, []string{"Bearer " + real}, f.api.authSeen())
	assert.Equal(t, 1, st.issued(), "the identity endpoint costs no mint")
	assert.Equal(t, 1, f.count(audit.ActionEgressDenied, map[string]any{"reason": "not_bound"}))

	requireNoneOf(t, map[string]string{
		"stdout": stdout, "stderr": stderr, "environment": strings.Join(rep.Environ, "\n"), "identity response": answer, "audit": f.auditJSON(),
	}, real, azureClientSecret)
	assert.Equal(t, 1, f.count(audit.ActionMint, map[string]any{"reason": "released"}))
	assert.Equal(t, 1, f.count(audit.ActionProxySession, map[string]any{"reason": "run_ended"}))
}

func TestAzureSwapsAtEgressToBoundHostsOnly(t *testing.T) { runSwapAtEgress(t, azureCase()) }

func TestAzureResponsesCarryThePlaceholderNotTheToken(t *testing.T) {
	runMasksResponse(t, azureCase())
}

func TestAzureRenewsTheTokenBehindAnUnchangedPlaceholder(t *testing.T) {
	runRenewal(t, azureCase())
}

func TestAzureCredentialIsClosedWhenTheRunEnds(t *testing.T) { runEndOfRun(t, azureCase()) }

func TestAzureResourceOutsideTheTableBindsToItsAPIHosts(t *testing.T) {
	const resource = "api://custom-app"
	st := &azureStandIn{resource: resource}
	f := startMintedDaemon(t, azureSpec(t, st, azurePolicy(resource, "api.contoso.example.com"), "api.contoso.example.com", "management.azure.com"))
	run := f.startRun(t, "azure")

	got, err := run.get("https://api.contoso.example.com/orders")
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, got.status, got.body)
	assert.Equal(t, []string{"Bearer " + st.token(1)}, f.api.authSeen())
	assert.Equal(t, "api://custom-app/.default", st.forms[0].Get("scope"))

	_, err = run.get(azureBoundURL)
	assert.Error(t, err, "the table's hosts do not apply once the policy names its own")
	assert.Equal(t, 1, f.count(audit.ActionEgressDenied, map[string]any{"reason": "not_bound"}))
	assert.Equal(t, 1, f.count(audit.ActionRunDecided, map[string]any{"connection": "azure", "hosts": []string{"api.contoso.example.com"}}),
		"the decision records the policy's hosts, not the template's: "+f.auditJSON())
}

func TestAzureRunIsRefusedByPolicy(t *testing.T) {
	cases := map[string]struct {
		resource string
		mutate   func(*mintedSpec)
		agent    bool
		perms    []string
		want     string
	}{
		"an agent":  {resource: azureResource, agent: true, want: "agent sessions cannot mint"},
		"no policy": {resource: azureResource, mutate: func(s *mintedSpec) { s.policy = nil }, want: "no mint.azure policy"},
		"a caller the policy does not list": {resource: azureResource, mutate: func(s *mintedSpec) {
			s.policy.Azure.Callers = []string{"service"}
		}, want: "not allowed to mint"},
		"a resource outside the policy":            {resource: azureResource, perms: []string{"resource=https://graph.microsoft.com"}, want: "not the policy's resource"},
		"an unknown resource without api_hosts":    {resource: "api://custom-app", want: "api_hosts is required for resource"},
		"a SQL resource, which is spoken over TDS": {resource: "https://database.windows.net/", want: "TDS"},
		"a SQL resource even with api_hosts": {resource: "https://database.windows.net/", mutate: func(s *mintedSpec) {
			s.policy.Azure.APIHosts = []string{"db.example.com"}
		}, want: "TDS"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			var mutate []func(*mintedSpec)
			if tc.mutate != nil {
				mutate = append(mutate, tc.mutate)
			}
			f, st := startAzureDaemon(t, tc.resource, mutate...)
			if tc.agent {
				f.env["CLAUDECODE"] = "1"
			}
			requireRefused(t, refusedRun(t, f, "azure", tc.perms...), tc.want)
			requireNothingMinted(t, f, st)
		})
	}
}
