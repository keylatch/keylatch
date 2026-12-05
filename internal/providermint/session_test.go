package providermint_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/keylatch/keylatch/internal/audit"
	"github.com/keylatch/keylatch/internal/backend"
	"github.com/keylatch/keylatch/internal/config"
	"github.com/keylatch/keylatch/internal/policy/mint"
	"github.com/keylatch/keylatch/internal/providermint"
	"github.com/keylatch/keylatch/internal/registry"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type countingStore struct {
	*store
	gets atomic.Int32
}

func (c *countingStore) Get(ctx context.Context, path string) ([]byte, backend.Meta, error) {
	c.gets.Add(1)
	return c.store.Get(ctx, path)
}

// tokenServer issues real-oauth-token-N, valid for expiresIn seconds.
type tokenServer struct {
	url    string
	mints  atomic.Int32
	expire int
}

func newTokenServer(t *testing.T, expiresIn int) *tokenServer {
	t.Helper()
	ts := &tokenServer{expire: expiresIn}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		n := ts.mints.Add(1)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"access_token": fmt.Sprintf("real-oauth-token-%d", n), "expires_in": ts.expire, "scope": "drive.readonly calendar.readonly",
		})
	}))
	t.Cleanup(srv.Close)
	ts.url = srv.URL
	return ts
}

func oauthSessionPolicy(endpoint string) config.MintPolicy {
	p := oauthPolicy(endpoint, 0)
	p.OAuth.APIHosts = []string{"api.example.com"}
	return p
}

func oauthRequest(t *testing.T, ts *tokenServer, em audit.Emitter) providermint.Request {
	t.Helper()
	return request(providermint.ProviderOAuth, oauthStore(t), policyConfig(oauthSessionPolicy(ts.url)), em)
}

func oauthTemplate() registry.ConnectionTemplate {
	return registry.ConnectionTemplate{
		Provider: providermint.ProviderOAuth, Category: "identity", MintedFields: []string{"access_token"},
		PlaceholderShape: registry.PlaceholderShape{MinLength: 40},
	}
}

func TestOpenMintsNothingAndReadsNoKey(t *testing.T) {
	ts := newTokenServer(t, 3599)
	st := &countingStore{store: oauthStore(t)}
	r := request(providermint.ProviderOAuth, st.store, policyConfig(oauthSessionPolicy(ts.url)), &recorder{})
	r.Store = st

	s, err := providermint.Open(context.Background(), r)
	require.NoError(t, err)
	assert.Zero(t, st.gets.Load())
	assert.Zero(t, ts.mints.Load())
	s.Close()
}

func TestOpenRefusals(t *testing.T) {
	ts := newTokenServer(t, 3599)
	cases := []struct {
		name   string
		mutate func(*providermint.Request)
		is     error
		text   string
	}{
		{"agent", func(r *providermint.Request) { r.Caller = mint.CallerAgent }, mint.ErrDenied, ""},
		{"no policy", func(r *providermint.Request) { r.Config = config.Config{} }, mint.ErrDenied, ""},
		{"no audit log", func(r *providermint.Request) { r.Audit = nil }, nil, "audit log"},
		{"no api hosts", func(r *providermint.Request) { r.Config = policyConfig(oauthPolicy(ts.url, 0)) }, mint.ErrInvalidProviderPolicy, "api_hosts"},
		{"public suffix host", func(r *providermint.Request) {
			p := oauthSessionPolicy(ts.url)
			p.OAuth.APIHosts = []string{"*.com"}
			r.Config = policyConfig(p)
		}, mint.ErrInvalidProviderPolicy, "api_hosts"},
		{"scope outside the policy", func(r *providermint.Request) { r.Scope = map[string][]string{"scope": {"mail.send"}} }, mint.ErrDenied, ""},
		{"scope key of another provider", func(r *providermint.Request) { r.Scope = map[string][]string{"resource": {"x"}} }, providermint.ErrUsage, ""},
		{"provider with no placeholder session", func(r *providermint.Request) { r.Template = tmpl(providermint.ProviderAWS) }, providermint.ErrUsage, ""},
		{"vault", func(r *providermint.Request) { r.Template = tmpl(providermint.ProviderVault) }, providermint.ErrUsage, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := oauthRequest(t, ts, &recorder{})
			tc.mutate(&r)
			_, err := providermint.Open(context.Background(), r)
			require.Error(t, err)
			if tc.is != nil {
				assert.ErrorIs(t, err, tc.is)
			}
			assert.Contains(t, err.Error(), tc.text)
		})
	}
	assert.Zero(t, ts.mints.Load())
}

func TestSessionMintsLazilyCachesAndReturnsCopies(t *testing.T) {
	ts := newTokenServer(t, 3599)
	em := &recorder{}
	s, err := providermint.Open(context.Background(), oauthRequest(t, ts, em))
	require.NoError(t, err)
	defer s.Close()
	assert.Empty(t, em.events)

	first, err := s.Value(context.Background(), "access_token")
	require.NoError(t, err)
	assert.Equal(t, "real-oauth-token-1", string(first))
	clear(first)

	second, err := s.Value(context.Background(), "access_token")
	require.NoError(t, err)
	assert.Equal(t, "real-oauth-token-1", string(second))
	assert.EqualValues(t, 1, ts.mints.Load())

	require.Len(t, em.events, 1)
	ev := em.events[0]
	assert.Equal(t, audit.ActionMint, ev.Action)
	assert.Equal(t, "placeholder", ev.RuntimeMode)
	assert.Equal(t, string(mint.CallerService), ev.Extra["caller_kind"])
	assert.NotContains(t, fmt.Sprint(ev.Extra), "real-oauth-token")
}

func TestSessionRefreshesInsideTheMargin(t *testing.T) {
	ts := newTokenServer(t, 3599)
	now := time.Now()
	r := oauthRequest(t, ts, &recorder{})
	r.Now = func() time.Time { return now }
	s, err := providermint.Open(context.Background(), r)
	require.NoError(t, err)
	defer s.Close()

	v, err := s.Value(context.Background(), "access_token")
	require.NoError(t, err)
	assert.Equal(t, "real-oauth-token-1", string(v))

	now = now.Add(30 * time.Minute)
	v, err = s.Value(context.Background(), "access_token")
	require.NoError(t, err)
	assert.Equal(t, "real-oauth-token-1", string(v), "more than the margin is left")
	assert.EqualValues(t, 1, ts.mints.Load())

	now = now.Add(28*time.Minute + 30*time.Second)
	v, err = s.Value(context.Background(), "access_token")
	require.NoError(t, err)
	assert.Equal(t, "real-oauth-token-2", string(v))
	assert.EqualValues(t, 2, ts.mints.Load())
}

func TestSessionRefusesOtherFields(t *testing.T) {
	ts := newTokenServer(t, 3599)
	s, err := providermint.Open(context.Background(), oauthRequest(t, ts, &recorder{}))
	require.NoError(t, err)
	defer s.Close()
	for _, field := range []string{"token", "refresh_token", "client_secret", ""} {
		_, err := s.Value(context.Background(), field)
		assert.Error(t, err, field)
	}
	assert.Zero(t, ts.mints.Load())
}

func TestSessionAfterCloseErrors(t *testing.T) {
	ts := newTokenServer(t, 3599)
	em := &recorder{}
	s, err := providermint.Open(context.Background(), oauthRequest(t, ts, em))
	require.NoError(t, err)
	_, err = s.Value(context.Background(), "access_token")
	require.NoError(t, err)

	s.Close()
	s.Close()
	_, err = s.Value(context.Background(), "access_token")
	require.Error(t, err)
	assert.Equal(t, []string{"ok:", "ok:released"}, em.reasons())
	last := em.events[len(em.events)-1]
	assert.Equal(t, "placeholder", last.RuntimeMode)
	assert.Equal(t, providermint.ProviderOAuth, last.Extra["provider"])
	assert.NotContains(t, fmt.Sprint(last.Extra), "real-oauth-token")
}

func TestSessionAuditFailureDropsTheToken(t *testing.T) {
	ts := newTokenServer(t, 3599)
	em := &recorder{}
	s, err := providermint.Open(context.Background(), oauthRequest(t, ts, em))
	require.NoError(t, err)
	defer s.Close()

	em.fail = true
	v, err := s.Value(context.Background(), "access_token")
	require.Error(t, err)
	assert.Empty(t, v)
	assert.EqualValues(t, 1, ts.mints.Load())

	em.fail = false
	v, err = s.Value(context.Background(), "access_token")
	require.NoError(t, err)
	assert.Equal(t, "real-oauth-token-2", string(v), "the first token was not kept")
}

func TestSessionAuditsAProviderMismatch(t *testing.T) {
	g := &gcpStub{expireAfter: 5 * time.Hour}
	st := fill(t, providermint.ProviderGCP, nil, map[string]string{"service_account_key": serviceAccountKey(t)})
	em := &recorder{}
	r := request(providermint.ProviderGCP, st, policyConfig(gcpPolicy()), em)
	r.Endpoints = g.servers(t)
	s, err := providermint.Open(context.Background(), r)
	require.NoError(t, err)
	defer s.Close()

	_, err = s.Value(context.Background(), "access_token")
	require.Error(t, err)
	assert.Equal(t, []string{"error:scope_mismatch"}, em.reasons())
}

func TestSessionSerialisesMinting(t *testing.T) {
	ts := newTokenServer(t, 3599)
	s, err := providermint.Open(context.Background(), oauthRequest(t, ts, &recorder{}))
	require.NoError(t, err)
	defer s.Close()
	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			v, err := s.Value(context.Background(), "access_token")
			assert.NoError(t, err)
			assert.Equal(t, "real-oauth-token-1", string(v))
		}()
	}
	wg.Wait()
	assert.EqualValues(t, 1, ts.mints.Load())
}

func TestSessionBindOAuth(t *testing.T) {
	ts := newTokenServer(t, 3599)
	s, err := providermint.Open(context.Background(), oauthRequest(t, ts, &recorder{}))
	require.NoError(t, err)
	defer s.Close()

	bound, err := s.Bind(oauthTemplate())
	require.NoError(t, err)
	assert.Equal(t, []string{"api.example.com"}, bound.Hosts)
	assert.Equal(t, []registry.Slot{{
		Field: "access_token", In: registry.SlotHeader, Name: "Authorization", Scheme: "Bearer", Hosts: []string{"api.example.com"},
	}}, bound.Slots)
	require.NoError(t, registry.ValidateBindings(bound))
	assert.Nil(t, s.Endpoint())
}

func TestSessionBindGCPKeepsTheTemplate(t *testing.T) {
	st := fill(t, providermint.ProviderGCP, nil, map[string]string{"service_account_key": "unused"})
	r := request(providermint.ProviderGCP, st, policyConfig(gcpPolicy()), &recorder{})
	s, err := providermint.Open(context.Background(), r)
	require.NoError(t, err)
	defer s.Close()

	template := registry.ConnectionTemplate{
		Provider: providermint.ProviderGCP, Hosts: []string{"*.googleapis.com"},
		Slots: []registry.Slot{{Field: "access_token", In: registry.SlotHeader, Name: "Authorization", Scheme: "Bearer", Hosts: []string{"*.googleapis.com"}}},
	}
	bound, err := s.Bind(template)
	require.NoError(t, err)
	assert.Equal(t, template, bound)

	ep := s.Endpoint()
	require.NotNil(t, ep)
	assert.Equal(t, providermint.EndpointGCEMetadata, ep.Protocol)
	assert.Equal(t, "access_token", ep.Field)
	assert.Equal(t, "target@p.iam.gserviceaccount.com", ep.Account)
	assert.Equal(t, gcpPolicy().GCP.Scopes, ep.Scopes)
	ep.Scopes[0] = "changed"
	assert.Equal(t, gcpPolicy().GCP.Scopes, s.Endpoint().Scopes, "the endpoint is a copy")
}

func TestSessionBindAzure(t *testing.T) {
	policy := azurePolicy(0)
	policy.Azure.Resource = "https://storage.azure.com/.default"
	r := request(providermint.ProviderAzure, azureStore(t), policyConfig(policy), &recorder{})
	s, err := providermint.Open(context.Background(), r)
	require.NoError(t, err)
	defer s.Close()

	bound, err := s.Bind(registry.ConnectionTemplate{Provider: providermint.ProviderAzure, MintedFields: []string{"access_token"}, Hosts: []string{"management.azure.com", "graph.microsoft.com"}})
	require.NoError(t, err)
	assert.Len(t, bound.Hosts, 5)
	require.Len(t, bound.Slots, 1)
	assert.Equal(t, bound.Hosts, bound.Slots[0].Hosts)
	assert.Equal(t, "Bearer", bound.Slots[0].Scheme)
	require.NoError(t, registry.ValidateBindings(bound))

	ep := s.Endpoint()
	require.NotNil(t, ep)
	assert.Equal(t, providermint.EndpointAppServiceIdentity, ep.Protocol)
	assert.Equal(t, "https://storage.azure.com/.default", ep.Resource)
	assert.Empty(t, ep.Account)
}

func TestSessionAzureRefusals(t *testing.T) {
	for _, tc := range []struct {
		name, resource string
		hosts          []string
		ok             bool
	}{
		{"unknown resource without api_hosts", "api://vault-reader", nil, false},
		{"unknown resource with api_hosts", "api://vault-reader", []string{"api.example.com"}, true},
		{"sql", "https://database.windows.net/", nil, false},
		{"sql with api_hosts", "https://database.windows.net/", []string{"api.example.com"}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			policy := azurePolicy(0)
			policy.Azure.Resource, policy.Azure.APIHosts = tc.resource, tc.hosts
			_, err := providermint.Open(context.Background(), request(providermint.ProviderAzure, azureStore(t), policyConfig(policy), &recorder{}))
			if tc.ok {
				require.NoError(t, err)
				return
			}
			assert.ErrorIs(t, err, mint.ErrInvalidProviderPolicy)
		})
	}
}

func TestSessionAzureMintsForThePolicysResource(t *testing.T) {
	var form url.Values
	policy := azurePolicy(0)
	policy.Azure.APIHosts = []string{"api.example.com"}
	r := request(providermint.ProviderAzure, azureStore(t), policyConfig(policy), &recorder{})
	r.Endpoints.AzureAuthority = azureServer(t, "api://vault-reader", 3599, &form)
	s, err := providermint.Open(context.Background(), r)
	require.NoError(t, err)
	defer s.Close()
	v, err := s.Value(context.Background(), "access_token")
	require.NoError(t, err)
	assert.NotEmpty(t, v)
	assert.Equal(t, "api://vault-reader/.default", form.Get("scope"))
}
