package cloudcreds

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"cloud.google.com/go/compute/metadata"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore/policy"
	"github.com/Azure/azure-sdk-for-go/sdk/azidentity"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/oauth2/google"
)

const servedToken = "klph_served-placeholder-0123456789"

func testConfig(provider string) Config {
	return Config{
		Provider: provider, Token: servedToken, Account: "app@project.iam.gserviceaccount.com",
		Scopes:   []string{"https://www.googleapis.com/auth/devstorage.read_only"},
		Resource: "https://management.azure.com/",
	}
}

func start(t *testing.T, provider string) *Server {
	t.Helper()
	s, err := Start(context.Background(), testConfig(provider))
	require.NoError(t, err)
	t.Cleanup(s.Close)
	return s
}

func gcpToken(s *Server) *http.Request {
	r := httptest.NewRequest("GET", s.base+"/computeMetadata/v1/instance/service-accounts/default/token", nil)
	r.Header.Set("Metadata-Flavor", "Google")
	return r
}

func azureToken(s *Server) *http.Request {
	r := httptest.NewRequest("GET", s.IdentityEndpoint()+"?api-version=2018-02-01&resource="+url.QueryEscape(s.cfg.Resource), nil)
	r.Header.Set("X-IDENTITY-HEADER", s.IdentityHeader())
	return r
}

func TestOfficialGoogleSDK(t *testing.T) {
	s := start(t, "gcp")
	t.Setenv("GCE_METADATA_HOST", s.MetadataHost())
	t.Setenv("GCE_METADATA_IP", s.Addr())
	client := metadata.NewClient(&http.Client{Timeout: 5 * time.Second})
	email, err := client.EmailWithContext(context.Background(), "default")
	require.NoError(t, err)
	assert.Equal(t, s.cfg.Account, email)
	project, err := client.ProjectIDWithContext(context.Background())
	require.NoError(t, err)
	assert.Equal(t, "project", project)
	token, err := google.ComputeTokenSource("default", s.cfg.Scopes...).Token()
	require.NoError(t, err)
	assert.Equal(t, servedToken, token.AccessToken)
	assert.WithinDuration(t, time.Now().Add(tokenSpan), token.Expiry, time.Minute)
	assert.NotContains(t, s.MetadataHost(), token.AccessToken)
}

func TestOfficialAzureSDK(t *testing.T) {
	s := start(t, "azure")
	for _, name := range []string{"MSI_ENDPOINT", "MSI_SECRET", "IMDS_ENDPOINT", "IDENTITY_SERVER_THUMBPRINT"} {
		t.Setenv(name, "")
	}
	t.Setenv("IDENTITY_ENDPOINT", s.IdentityEndpoint())
	t.Setenv("IDENTITY_HEADER", s.IdentityHeader())
	credential, err := azidentity.NewManagedIdentityCredential(nil)
	require.NoError(t, err)
	token, err := credential.GetToken(context.Background(), policy.TokenRequestOptions{Scopes: []string{strings.TrimRight(s.cfg.Resource, "/") + "/.default"}})
	require.NoError(t, err)
	assert.Equal(t, servedToken, token.Token)
	assert.WithinDuration(t, time.Now().Add(tokenSpan), token.ExpiresOn, time.Minute)
	assert.NotContains(t, s.IdentityEndpoint()+s.IdentityHeader(), token.Token)
}

func TestGCPMetadataAndRefusals(t *testing.T) {
	s := start(t, "gcp")
	for _, tc := range []struct {
		path string
		code int
	}{
		{"instance/service-accounts/", 200},
		{"instance/service-accounts/default/scopes", 200},
		{"instance/service-accounts/default/?recursive=true", 200},
		{"instance/service-accounts/default/token", 200},
		{"instance/service-accounts/default/token?scopes=unapproved", 403},
		{"instance/service-accounts/default/token?scopes=a&scopes=b", 403},
		{"instance/service-accounts/default/token?unknown=x", 403},
		{"instance/service-accounts/default/token?scopes=%zz", 400},
		{"instance/service-accounts/default/email?unknown=x", 400},
		{"instance/service-accounts/other/token", 404},
		{"universe/universe-domain", 404},
	} {
		r := httptest.NewRequest("GET", s.base+"/computeMetadata/v1/"+tc.path, nil)
		r.Header.Set("Metadata-Flavor", "Google")
		w := httptest.NewRecorder()
		s.serve(w, r)
		assert.Equal(t, tc.code, w.Code, tc.path)
		if tc.code != 200 {
			assert.NotContains(t, w.Body.String(), servedToken)
		}
	}
}

func TestGCPScopesMayBeListedInAnyOrder(t *testing.T) {
	cfg := testConfig("gcp")
	cfg.Scopes = []string{"scope-b", "scope-a"}
	s, err := Start(context.Background(), cfg)
	require.NoError(t, err)
	t.Cleanup(s.Close)
	r := httptest.NewRequest("GET", s.base+"/computeMetadata/v1/instance/service-accounts/default/token?scopes=scope-a,scope-b", nil)
	r.Header.Set("Metadata-Flavor", "Google")
	w := httptest.NewRecorder()
	s.serve(w, r)
	assert.Equal(t, 200, w.Code)
}

func TestGCPPing(t *testing.T) {
	s := start(t, "gcp")
	for _, target := range []string{"http://" + s.Addr() + "/", s.base + "/"} {
		r := httptest.NewRequest("GET", target, nil)
		r.Header.Set("Metadata-Flavor", "Google")
		w := httptest.NewRecorder()
		s.serve(w, r)
		assert.Equal(t, 200, w.Code, target)
		assert.Equal(t, "Google", w.Header().Get("Metadata-Flavor"))
		assert.Empty(t, w.Body.String())

		r = httptest.NewRequest("GET", target, nil)
		w = httptest.NewRecorder()
		s.serve(w, r)
		assert.Equal(t, 403, w.Code, "no flavor header: "+target)

		r = httptest.NewRequest("POST", target, nil)
		r.Header.Set("Metadata-Flavor", "Google")
		w = httptest.NewRecorder()
		s.serve(w, r)
		assert.Equal(t, 403, w.Code, "method: "+target)

		r = httptest.NewRequest("GET", target, nil)
		r.Header.Set("Metadata-Flavor", "Google")
		r.Host = "evil.example"
		w = httptest.NewRecorder()
		s.serve(w, r)
		assert.Equal(t, 403, w.Code, "host: "+target)
	}
	azure := start(t, "azure")
	w := httptest.NewRecorder()
	r := httptest.NewRequest("GET", "http://"+azure.Addr()+"/", nil)
	r.Header.Set("Metadata-Flavor", "Google")
	azure.serve(w, r)
	assert.Equal(t, 403, w.Code, "azure has no ping")
}

func TestAzureIMDSAndRefusals(t *testing.T) {
	s := start(t, "azure")
	base := s.IdentityEndpoint() + "?api-version=2018-02-01&resource=" + url.QueryEscape(s.cfg.Resource)
	for _, tc := range []struct {
		suffix, header, value string
		code                  int
	}{
		{"", "Metadata", "true", 200},
		{"", "X-IDENTITY-HEADER", s.IdentityHeader(), 200},
		{"", "X-IDENTITY-HEADER", "wrong", 403},
		{"", "", "", 403},
		{"&resource=other", "Metadata", "true", 400},
		{"&client_id=other", "Metadata", "true", 400},
		{"&x=%zz", "Metadata", "true", 400},
	} {
		r := httptest.NewRequest("GET", base+tc.suffix, nil)
		if tc.header != "" {
			r.Header.Set(tc.header, tc.value)
		}
		w := httptest.NewRecorder()
		s.serve(w, r)
		assert.Equal(t, tc.code, w.Code)
		if tc.code != 200 {
			assert.NotContains(t, w.Body.String(), servedToken)
		}
	}
	for _, query := range []string{"api-version=2018-02-01&resource=other", "api-version=other&resource=" + url.QueryEscape(s.cfg.Resource)} {
		r := httptest.NewRequest("GET", s.IdentityEndpoint()+"?"+query, nil)
		r.Header.Set("Metadata", "true")
		w := httptest.NewRecorder()
		s.serve(w, r)
		assert.NotEqual(t, 200, w.Code)
	}
}

func TestAzureAPIVersionsAndResourceSlash(t *testing.T) {
	s := start(t, "azure")
	for _, tc := range []struct {
		version, resource string
		code              int
	}{
		{"2018-02-01", "https://management.azure.com", 200},
		{"2019-08-01", "https://management.azure.com/", 200},
		{"2020-01-01", "https://management.azure.com/", 400},
		{"", "https://management.azure.com/", 400},
	} {
		r := httptest.NewRequest("GET", s.IdentityEndpoint()+"?api-version="+tc.version+"&resource="+url.QueryEscape(tc.resource), nil)
		r.Header.Set("X-IDENTITY-HEADER", s.IdentityHeader())
		w := httptest.NewRecorder()
		s.serve(w, r)
		assert.Equal(t, tc.code, w.Code, tc.version+" "+tc.resource)
	}
}

func TestWrongHostPathMethodAndForwardingDenied(t *testing.T) {
	for _, provider := range []string{"gcp", "azure"} {
		s := start(t, provider)
		for _, kind := range []string{"host", "path", "method", "forwarded", "xff", "google_header"} {
			r := gcpToken(s)
			if provider == "azure" {
				r = azureToken(s)
				r.Header.Del("X-IDENTITY-HEADER")
				r.Header.Set("Metadata", "true")
			}
			switch kind {
			case "host":
				r.Host = "evil.example"
			case "path":
				r.URL.Path = "/unknown"
			case "method":
				r.Method = "POST"
			case "forwarded":
				r.Header.Set("Forwarded", "for=external")
			case "xff":
				r.Header.Set("X-Forwarded-For", "external")
			case "google_header":
				r.Header.Del("Metadata-Flavor")
				r.Header.Del("Metadata")
			}
			w := httptest.NewRecorder()
			s.serve(w, r)
			assert.Equal(t, 403, w.Code, provider+"/"+kind)
			assert.NotContains(t, w.Body.String(), servedToken)
		}
	}
}

func TestPathTokenIsRequired(t *testing.T) {
	s := start(t, "gcp")
	for _, path := range []string{
		"/computeMetadata/v1/instance/service-accounts/default/token",
		"/klph_wrong/computeMetadata/v1/instance/service-accounts/default/token",
		"/" + s.token + "x/computeMetadata/v1/instance/service-accounts/default/token",
	} {
		r := httptest.NewRequest("GET", "http://"+s.Addr()+path, nil)
		r.Header.Set("Metadata-Flavor", "Google")
		w := httptest.NewRecorder()
		s.serve(w, r)
		assert.Equal(t, 403, w.Code, path)
		assert.NotContains(t, w.Body.String(), servedToken)
	}
}

// TestNoRouteServesAnythingButTheToken walks every route with every header an
// SDK sends and checks that the served token is the only secret that can come
// back, and only from the token routes.
func TestNoRouteServesAnythingButTheToken(t *testing.T) {
	for _, provider := range []string{"gcp", "azure"} {
		s := start(t, provider)
		other := strings.Replace(servedToken, "served", "other", 1)
		routes := []string{"", "/", "/" + s.token, "/" + s.token + "/", "/computeMetadata/v1/", "/" + s.token + "/metadata/identity/oauth2/token", "/" + s.token + "/computeMetadata/v1/instance/service-accounts/default/token", "/" + s.token + "/computeMetadata/v1/instance/attributes/", "/" + s.token + "/computeMetadata/v1/instance/service-accounts/default/identity"}
		for _, route := range routes {
			r := httptest.NewRequest("GET", "http://"+s.Addr()+"/", nil)
			r.URL.Path = route
			r.Header.Set("Metadata-Flavor", "Google")
			r.Header.Set("Metadata", "true")
			r.Header.Set("X-IDENTITY-HEADER", s.IdentityHeader())
			w := httptest.NewRecorder()
			s.serve(w, r)
			body := w.Body.String()
			assert.NotContains(t, body, other, route)
			if strings.Contains(body, servedToken) {
				assert.Contains(t, route, "token", route)
				assert.Equal(t, 200, w.Code, route)
			}
		}
	}
}

func TestTokenResponse(t *testing.T) {
	s := start(t, "gcp")
	resp, err := (&http.Client{Timeout: 5 * time.Second}).Do(mustRequest(t, s))
	require.NoError(t, err)
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	assert.Equal(t, "no-store", resp.Header.Get("Cache-Control"))
	var token map[string]any
	require.NoError(t, json.Unmarshal(body, &token))
	assert.Equal(t, servedToken, token["access_token"])
	assert.Equal(t, "Bearer", token["token_type"])
	assert.EqualValues(t, tokenSpan.Seconds(), token["expires_in"])

	again, err := (&http.Client{Timeout: 5 * time.Second}).Do(mustRequest(t, s))
	require.NoError(t, err)
	defer func() { _ = again.Body.Close() }()
	var second map[string]any
	require.NoError(t, json.NewDecoder(again.Body).Decode(&second))
	assert.Equal(t, token, second, "a refetch returns the same value")
}

func mustRequest(t *testing.T, s *Server) *http.Request {
	t.Helper()
	r, err := http.NewRequest("GET", s.base+"/computeMetadata/v1/instance/service-accounts/default/token", nil)
	require.NoError(t, err)
	r.Header.Set("Metadata-Flavor", "Google")
	return r
}

func TestAzureTokenResponse(t *testing.T) {
	now := time.Date(2030, 1, 2, 3, 4, 5, 0, time.UTC)
	cfg := testConfig("azure")
	cfg.Now = func() time.Time { return now }
	s, err := Start(context.Background(), cfg)
	require.NoError(t, err)
	t.Cleanup(s.Close)
	w := httptest.NewRecorder()
	s.serve(w, azureToken(s))
	require.Equal(t, 200, w.Code)
	var token map[string]string
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &token))
	assert.Equal(t, servedToken, token["access_token"])
	assert.Equal(t, "3600", token["expires_in"])
	assert.Equal(t, strconv.FormatInt(now.Add(time.Hour).Unix(), 10), token["expires_on"])
	assert.Equal(t, s.cfg.Resource, token["resource"])
}

func TestCancellationAndCloseStopTheEndpoint(t *testing.T) {
	for _, byCancel := range []bool{true, false} {
		ctx, cancel := context.WithCancel(context.Background())
		s, err := Start(ctx, testConfig("gcp"))
		require.NoError(t, err)
		if byCancel {
			cancel()
		} else {
			s.Close()
		}
		require.Eventually(t, func() bool {
			resp, err := http.Get(s.base)
			if resp != nil {
				_ = resp.Body.Close()
			}
			return err != nil
		}, 2*time.Second, 5*time.Millisecond)
		cancel()
	}
}

func TestInvalidConfiguration(t *testing.T) {
	for _, mutate := range []func(*Config){
		func(c *Config) { c.Provider = "other" }, func(c *Config) { c.Token = "" }, func(c *Config) { c.Token = "a\nb" },
		func(c *Config) { c.Account = "" }, func(c *Config) { c.Scopes = nil }, func(c *Config) { c.Provider = "azure"; c.Resource = "" },
	} {
		cfg := testConfig("gcp")
		mutate(&cfg)
		s, err := Start(context.Background(), cfg)
		require.Error(t, err)
		assert.Nil(t, s)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := Start(ctx, testConfig("gcp"))
	assert.Error(t, err)
}
