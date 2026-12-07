//go:build !windows

package control

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keylatch/keylatch/internal/config"
	"github.com/keylatch/keylatch/internal/exitcode"
	"github.com/keylatch/keylatch/internal/mintsession"
	"github.com/keylatch/keylatch/internal/placeholder"
	"github.com/keylatch/keylatch/internal/policy/mint"
	"github.com/keylatch/keylatch/internal/providermint"
	"github.com/keylatch/keylatch/internal/registry"
)

// fakeBound is a credential whose Bind is chosen by the test.
type fakeBound struct {
	bind func(registry.ConnectionTemplate) (registry.ConnectionTemplate, error)
}

func (fakeBound) Value(context.Context, string) ([]byte, error) { return nil, errors.New("unused") }
func (fakeBound) Close()                                        {}
func (f fakeBound) Bind(t registry.ConnectionTemplate) (registry.ConnectionTemplate, error) {
	return f.bind(t)
}

type plainCredential struct{}

func (plainCredential) Value(context.Context, string) ([]byte, error) { return nil, nil }
func (plainCredential) Close()                                        {}

func initRegistry(t *testing.T) {
	t.Helper()
	require.NoError(t, registry.InitFromConfig(context.Background(), func(string) string { return "" }))
}

func bearer(hosts ...string) registry.Slot {
	return registry.Slot{Field: "access_token", In: registry.SlotHeader, Name: "Authorization", Scheme: "Bearer", Hosts: hosts}
}

func TestBindCredentialNarrowsToAValidTemplate(t *testing.T) {
	initRegistry(t)
	tmpl, err := registry.Get("azure")
	require.NoError(t, err)

	narrow := fakeBound{bind: func(t registry.ConnectionTemplate) (registry.ConnectionTemplate, error) {
		t.Hosts = []string{"management.azure.com"}
		t.Slots = []registry.Slot{bearer("management.azure.com")}
		return t, nil
	}}
	bound, err := bindCredential(narrow, tmpl)
	require.NoError(t, err)
	require.NoError(t, registry.ValidateBindings(bound))
	assert.Equal(t, []string{"management.azure.com"}, bound.Hosts)
	assert.Len(t, tmpl.Hosts, 8, "the registry template is not changed")

	same, err := bindCredential(plainCredential{}, tmpl)
	require.NoError(t, err)
	assert.Equal(t, tmpl, same)
	same, err = bindCredential(nil, tmpl)
	require.NoError(t, err)
	assert.Equal(t, tmpl, same)
}

func TestBindCredentialRefusesWhatWidens(t *testing.T) {
	initRegistry(t)
	tmpl, err := registry.Get("azure")
	require.NoError(t, err)

	for name, bind := range map[string]func(*registry.ConnectionTemplate){
		"a query slot": func(t *registry.ConnectionTemplate) {
			t.Slots = append(t.Slots, registry.Slot{Field: "access_token", In: registry.SlotQuery, Name: "access_token", Hosts: []string{"management.azure.com"}})
		},
		"a basic slot": func(t *registry.ConnectionTemplate) {
			t.Slots = []registry.Slot{{Field: "access_token", In: registry.SlotBasic, Part: registry.BasicPassword, Hosts: []string{"management.azure.com"}}}
		},
		"another header": func(t *registry.ConnectionTemplate) {
			t.Slots = []registry.Slot{{Field: "access_token", In: registry.SlotHeader, Name: "X-Api-Key", Hosts: []string{"management.azure.com"}}}
		},
		"another scheme": func(t *registry.ConnectionTemplate) {
			t.Slots = []registry.Slot{{Field: "access_token", In: registry.SlotHeader, Name: "Authorization", Scheme: "token", Hosts: []string{"management.azure.com"}}}
		},
		"no scheme": func(t *registry.ConnectionTemplate) {
			t.Slots = []registry.Slot{{Field: "access_token", In: registry.SlotHeader, Name: "Authorization", Hosts: []string{"management.azure.com"}}}
		},
		"another field": func(t *registry.ConnectionTemplate) {
			t.SecretFields = append(t.SecretFields, registry.SecretField{Name: "client_secret"})
			t.Slots = []registry.Slot{{Field: "client_secret", In: registry.SlotHeader, Name: "Authorization", Scheme: "Bearer", Hosts: []string{"management.azure.com"}}}
		},
		"no slot": func(t *registry.ConnectionTemplate) { t.Slots = nil },
		"a public suffix": func(t *registry.ConnectionTemplate) {
			t.Hosts = []string{"*.com"}
			t.Slots = []registry.Slot{bearer("*.com")}
		},
		"a slot host the template does not list": func(t *registry.ConnectionTemplate) {
			t.Hosts = []string{"management.azure.com"}
			t.Slots = []registry.Slot{bearer("graph.microsoft.com")}
		},
		"an adapter": func(t *registry.ConnectionTemplate) {
			t.Adapter = registry.Adapter{Kind: registry.AdapterGitCredential, Field: "access_token", Hosts: []string{"management.azure.com"}}
		},
		"another provider": func(t *registry.ConnectionTemplate) { t.Provider = "github-app" },
		"another minted field": func(t *registry.ConnectionTemplate) {
			t.MintedFields = []string{"access_token", "refresh_token"}
		},
		"a looser shape": func(t *registry.ConnectionTemplate) { t.PlaceholderShape = registry.PlaceholderShape{MinLength: 1} },
	} {
		t.Run(name, func(t *testing.T) {
			widen := fakeBound{bind: func(tm registry.ConnectionTemplate) (registry.ConnectionTemplate, error) {
				tm.Hosts = []string{"management.azure.com"}
				tm.Slots = []registry.Slot{bearer("management.azure.com")}
				bind(&tm)
				return tm, nil
			}}
			got, err := bindCredential(widen, tmpl)
			require.Error(t, err)
			assert.ErrorIs(t, err, mint.ErrDenied)
			assert.Equal(t, tmpl, got, "the unchanged template comes back")
		})
	}
}

func TestBindCredentialPassesTheCredentialsRefusalOn(t *testing.T) {
	initRegistry(t)
	tmpl, err := registry.Get("azure")
	require.NoError(t, err)
	refuse := fakeBound{bind: func(registry.ConnectionTemplate) (registry.ConnectionTemplate, error) {
		return registry.ConnectionTemplate{}, fmt.Errorf("%w: mint.azure: api_hosts is required", mint.ErrInvalidProviderPolicy)
	}}
	_, err = bindCredential(refuse, tmpl)
	assert.ErrorIs(t, err, mint.ErrInvalidProviderPolicy)
}

// providerWorld is a server that opens the real provider credentials for the
// shipped gcp, azure and oauth-refresh templates.
type providerWorld struct {
	srv *Server
	mgr *placeholder.Manager
}

func newProviderWorld(t *testing.T, mutate func(*config.Config)) *providerWorld {
	t.Helper()
	initRegistry(t)
	em := &recordingAudit{}
	cfg := config.Config{Connections: map[string]config.ConnectionPolicy{
		"gcp": {Mint: &config.MintPolicy{GCP: &config.GCPMintPolicy{
			ServiceAccount: "target@p.iam.gserviceaccount.com", Scopes: []string{"https://www.googleapis.com/auth/bigquery", "https://www.googleapis.com/auth/devstorage.read_only"},
		}}},
		"azure": {Mint: &config.MintPolicy{Azure: &config.AzureMintPolicy{Resource: "https://vault.azure.net/.default"}}},
		"oauth-refresh": {Mint: &config.MintPolicy{OAuth: &config.OAuthMintPolicy{
			TokenEndpoint: "https://idp.example.com/token", Scopes: []string{"drive.readonly"}, APIHosts: []string{"api.example.com"},
		}}},
	}}
	if mutate != nil {
		mutate(&cfg)
	}
	mgr, err := placeholder.NewManager(placeholder.Config{Resolver: unusedResolver{t}, Audit: em})
	require.NoError(t, err)
	t.Cleanup(mgr.Close)
	srv := NewServer(Config{
		Env: func(string) string { return "" }, Placeholders: mgr,
		Mint: func(ctx context.Context, kind Kind, rr *RunRequest) (placeholder.Credential, error) {
			tmpl, err := registry.Get(rr.Connection)
			if err != nil {
				return nil, fmt.Errorf("%w: %q", mintsession.ErrUsage, rr.Connection)
			}
			s, err := providermint.Open(ctx, providermint.Request{
				Template: tmpl, Config: cfg, Connection: rr.Connection, Caller: mint.CallerKind(kind), Audit: em,
			})
			if err != nil {
				return nil, err
			}
			return s, nil
		},
	})
	return &providerWorld{srv: srv, mgr: mgr}
}

func (w *providerWorld) open(kind Kind, connection string) Response {
	return w.srv.placeholderSession(context.Background(), kind, &RunRequest{Connection: connection, Runtime: "placeholder", Command: []string{"tool"}}, nil, grant{})
}

func (w *providerWorld) token(t *testing.T, resp Response) string {
	t.Helper()
	sess, ok := w.mgr.Get(resp.Session.ProxyID)
	require.True(t, ok)
	tok, ok := sess.Placeholders()["access_token"]
	require.True(t, ok)
	return tok
}

func envSet(resp Response) map[string]string {
	out := map[string]string{}
	for _, a := range resp.Session.Env.Set {
		out[a.Name] = a.Value
	}
	return out
}

func TestProviderSessionsFillTheCredentialEndpoint(t *testing.T) {
	w := newProviderWorld(t, nil)

	gcp := w.open(KindHost, "gcp")
	require.True(t, gcp.OK, gcp.Error)
	token := w.token(t, gcp)
	assert.True(t, strings.HasPrefix(token, "ya29."))
	assert.GreaterOrEqual(t, len(token), 120)
	assert.Equal(t, &CredentialEndpoint{
		Protocol: EndpointGCEMetadata, Field: "access_token", Token: token, Account: "target@p.iam.gserviceaccount.com",
		Scopes: []string{"https://www.googleapis.com/auth/bigquery", "https://www.googleapis.com/auth/devstorage.read_only"},
	}, gcp.Session.CredentialEndpoint)
	assert.Equal(t, token, envSet(gcp)["GOOGLE_OAUTH_ACCESS_TOKEN"])
	for _, name := range []string{"GOOGLE_APPLICATION_CREDENTIALS", "GCE_METADATA_HOST", "GCE_METADATA_IP", "CLOUDSDK_AUTH_ACCESS_TOKEN_FILE"} {
		assert.Contains(t, gcp.Session.Env.Strip, name)
		assert.NotContains(t, envSet(gcp), name, "the daemon does not set the endpoint variables")
	}

	azure := w.open(KindHost, "azure")
	require.True(t, azure.OK, azure.Error)
	token = w.token(t, azure)
	assert.GreaterOrEqual(t, len(token), 40)
	assert.Equal(t, &CredentialEndpoint{
		Protocol: EndpointAppServiceIdentity, Field: "access_token", Token: token, Resource: "https://vault.azure.net/.default",
	}, azure.Session.CredentialEndpoint)
	for _, name := range []string{"IDENTITY_ENDPOINT", "IDENTITY_HEADER"} {
		assert.Contains(t, azure.Session.Env.Strip, name)
		assert.NotContains(t, envSet(azure), name)
	}

	oauth := w.open(KindHost, "oauth-refresh")
	require.True(t, oauth.OK, oauth.Error)
	assert.Nil(t, oauth.Session.CredentialEndpoint)
	assert.Equal(t, w.token(t, oauth), envSet(oauth)["OAUTH_ACCESS_TOKEN"])
}

func TestProviderSessionsOpenOnTheNarrowedTemplate(t *testing.T) {
	w := newProviderWorld(t, func(c *config.Config) {
		c.Connections["azure"].Mint.Azure.Resource = "https://graph.microsoft.com"
	})
	resp := w.open(KindHost, "azure")
	require.True(t, resp.OK, resp.Error)
	sess, ok := w.mgr.Get(resp.Session.ProxyID)
	require.True(t, ok)
	assert.Equal(t, "azure", sess.Connection())
}

func TestProviderSessionsRefuseByPolicy(t *testing.T) {
	for name, tc := range map[string]struct {
		connection string
		kind       Kind
		mutate     func(*config.Config)
		wantText   string
	}{
		"an agent": {connection: "gcp", kind: KindAgent, wantText: "agent"},
		"no policy": {connection: "gcp", kind: KindHost, wantText: "no mint.gcp policy", mutate: func(c *config.Config) {
			delete(c.Connections, "gcp")
		}},
		"oauth without api_hosts": {connection: "oauth-refresh", kind: KindHost, wantText: "api_hosts", mutate: func(c *config.Config) {
			c.Connections["oauth-refresh"].Mint.OAuth.APIHosts = nil
		}},
		"oauth api_hosts that are a public suffix": {connection: "oauth-refresh", kind: KindHost, wantText: "api_hosts", mutate: func(c *config.Config) {
			c.Connections["oauth-refresh"].Mint.OAuth.APIHosts = []string{"*.com"}
		}},
		"azure with an unknown resource": {connection: "azure", kind: KindHost, wantText: "api_hosts", mutate: func(c *config.Config) {
			c.Connections["azure"].Mint.Azure.Resource = "api://custom"
		}},
		"azure sql": {connection: "azure", kind: KindHost, wantText: "TDS", mutate: func(c *config.Config) {
			c.Connections["azure"].Mint.Azure.Resource = "https://database.windows.net/"
		}},
	} {
		t.Run(name, func(t *testing.T) {
			w := newProviderWorld(t, tc.mutate)
			resp := w.open(tc.kind, tc.connection)
			assert.False(t, resp.OK)
			assert.Equal(t, CodeRefused, resp.Code)
			assert.Equal(t, exitcode.PolicyDeny, resp.ExitCode)
			assert.Contains(t, resp.Error, tc.wantText)
			assert.Nil(t, resp.Session)
		})
	}
}

func TestMintRefusalMapsProviderErrors(t *testing.T) {
	for name, tc := range map[string]struct {
		err  error
		code string
		exit int
	}{
		"denied":                  {fmt.Errorf("%w: scope", mint.ErrDenied), CodeRefused, exitcode.PolicyDeny},
		"invalid github policy":   {fmt.Errorf("%w: x", mint.ErrInvalidPolicy), CodeRefused, exitcode.PolicyDeny},
		"invalid provider policy": {fmt.Errorf("%w: mint.oauth: api_hosts", mint.ErrInvalidProviderPolicy), CodeRefused, exitcode.PolicyDeny},
		"provider usage":          {fmt.Errorf("%w: aws cannot be served", providermint.ErrUsage), CodeBadRequest, exitcode.UserError},
		"github usage":            {fmt.Errorf("%w: name a repository", mintsession.ErrUsage), CodeBadRequest, exitcode.UserError},
		"anything else":           {errors.New("the provider is down"), CodeUnavailable, exitcode.OperationFailed},
	} {
		t.Run(name, func(t *testing.T) {
			resp := mintRefusal(Response{Kind: KindHuman}, tc.err)
			assert.False(t, resp.OK)
			assert.Equal(t, tc.code, resp.Code)
			assert.Equal(t, tc.exit, resp.ExitCode)
			assert.Equal(t, tc.err.Error(), resp.Error)
		})
	}
}
