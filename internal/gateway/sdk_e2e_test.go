package gateway

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keylatch/keylatch/internal/gateway/token"
	"github.com/keylatch/keylatch/internal/registry"
	"github.com/keylatch/keylatch/internal/runner"
	"github.com/keylatch/keylatch/internal/runtime"
)

const (
	sdkOpenAIKey     = "sk-sdk-e2e-openai-0123456789abcdef"
	sdkAnthropicKey  = "sk-sdk-e2e-anthropic-0123456789abcdef"
	sdkOpenRouterKey = "sk-or-sdk-e2e-0123456789abcdefghij"
)

// recordedRequest is one request the stand-in upstream received.
type recordedRequest struct {
	Method string
	Path   string
	Header http.Header
	Query  string
	Body   string
}

// sdkUpstream is a TLS stand-in for the provider APIs. It answers like the
// real endpoints and records every request.
type sdkUpstream struct {
	srv  *httptest.Server
	mu   sync.Mutex
	reqs []recordedRequest
}

func newSDKUpstream(t *testing.T) *sdkUpstream {
	t.Helper()
	u := &sdkUpstream{}
	u.srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		u.mu.Lock()
		u.reqs = append(u.reqs, recordedRequest{r.Method, r.URL.Path, r.Header.Clone(), r.URL.RawQuery, string(body)})
		u.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		switch r.Method + " " + strings.TrimPrefix(r.URL.Path, "/api") {
		case "POST /v1/chat/completions":
			_, _ = io.WriteString(w, `{"id":"c1","object":"chat.completion","created":1,"model":"gpt-test","choices":[{"index":0,"finish_reason":"stop","message":{"role":"assistant","content":"pong"}}]}`)
		case "GET /v1/models":
			_, _ = io.WriteString(w, `{"object":"list","data":[{"id":"gpt-test","object":"model","created":1,"owned_by":"test"}]}`)
		case "POST /v1/messages":
			_, _ = io.WriteString(w, `{"id":"m1","type":"message","role":"assistant","model":"claude-test","content":[{"type":"text","text":"pong"}],"stop_reason":"end_turn","usage":{"input_tokens":1,"output_tokens":1}}`)
		default:
			w.WriteHeader(http.StatusNotFound)
			_, _ = io.WriteString(w, `{"error":"stand-in: unknown route"}`)
		}
	}))
	t.Cleanup(u.srv.Close)
	return u
}

func (u *sdkUpstream) requests() []recordedRequest {
	u.mu.Lock()
	defer u.mu.Unlock()
	return append([]recordedRequest(nil), u.reqs...)
}

// sdkGateway starts a real gateway listener whose upstream calls all land on
// the stand-in, whatever host the route names.
type sdkGateway struct {
	h    *scHarness
	url  string
	addr string
}

func newSDKGateway(t *testing.T, up *sdkUpstream) *sdkGateway {
	t.Helper()
	vault := &scVault{values: map[string][]byte{
		"default/ai/openai/api_key":     []byte(sdkOpenAIKey),
		"default/ai/anthropic/api_key":  []byte(sdkAnthropicKey),
		"default/ai/openrouter/api_key": []byte(sdkOpenRouterKey),
	}}
	h := scNewHarness(t, vault)
	tr := up.srv.Client().Transport.(*http.Transport).Clone()
	tr.TLSClientConfig = &tls.Config{InsecureSkipVerify: true} //nolint:gosec // stand-in upstream with a self-signed cert
	tr.DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, up.srv.Listener.Addr().String())
	}
	client := &http.Client{Transport: tr}
	h.srv.defaultHTTPClient = client
	for k := range h.srv.httpClients {
		h.srv.httpClients[k] = client
	}
	ts := httptest.NewServer(h.srv.httpSrv.Handler)
	t.Cleanup(ts.Close)
	return &sdkGateway{h: h, url: ts.URL, addr: strings.TrimPrefix(ts.URL, "http://")}
}

// capsFor returns every capability the gateway routes for provider.
func (g *sdkGateway) capsFor(provider string) []string {
	seen := map[string]bool{}
	var caps []string
	for _, rt := range g.h.srv.Routes() {
		if rt.Provider == provider && !seen[rt.Capability] {
			seen[rt.Capability] = true
			caps = append(caps, rt.Capability)
		}
	}
	return caps
}

func (g *sdkGateway) session(t *testing.T, provider string) string {
	t.Helper()
	return g.h.mint(t, func(s *token.TokenSpec) { s.Capabilities = g.capsFor(provider) })
}

func sdkRepoPath(t *testing.T, rel ...string) string {
	t.Helper()
	return filepath.Join(append([]string{"..", "..", "tests", "sdk"}, rel...)...)
}

// runSDK runs an SDK script as a child with the environment the sdk runner
// driver builds for provider.
func runSDK(t *testing.T, g *sdkGateway, provider, jwtStr string, argv ...string) string {
	t.Helper()
	tmpl, err := registry.Get(provider)
	require.NoError(t, err)
	// The child gets PATH and a throwaway HOME, not the developer's or CI's
	// environment: the SDK reaches the gateway over plain loopback HTTP, so it
	// needs no CA bundle (the TLS stand-in is the gateway's upstream).
	base := []string{"PATH=" + os.Getenv("PATH"), "HOME=" + t.TempDir()}
	env := runner.GatewaySessionEnv(runtime.RuntimeGatewaySDK, tmpl, runner.SDKBaseURL(tmpl, g.addr), jwtStr).
		Apply(base, true, nil)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
	cmd.Env = env
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	require.NoError(t, cmd.Run(), "SDK child failed:\n%s", out.String())
	return out.String()
}

// requireSDKTooling skips when the pinned SDKs are not installed, unless the
// sdk-e2e workflow demands them.
func requireSDKTooling(t *testing.T, dir string) {
	t.Helper()
	if _, err := os.Stat(sdkRepoPath(t, dir)); err != nil {
		if os.Getenv("KEYLATCH_SDK_E2E") == "1" {
			t.Fatalf("SDK tooling %s missing: %v", dir, err)
		}
		t.Skipf("SDK tooling %s not installed (see tests/sdk)", dir)
	}
}

// assertJWTNeverUpstream fails when the session token appears in any header
// name or value, the URL or the body the stand-in saw.
func assertJWTNeverUpstream(t *testing.T, reqs []recordedRequest, jwtStr string) {
	t.Helper()
	require.NotEmpty(t, reqs)
	for _, r := range reqs {
		for name, vals := range r.Header {
			assert.NotContains(t, name, jwtStr)
			for _, v := range vals {
				assert.NotContains(t, v, jwtStr, "header %s carries the session token", name)
			}
		}
		assert.NotContains(t, r.Path+r.Query+r.Body, jwtStr)
	}
}

func TestSDKE2E_NodeOpenAI(t *testing.T) {
	requireSDKTooling(t, "node/node_modules")
	up := newSDKUpstream(t)
	g := newSDKGateway(t, up)
	jwtStr := g.session(t, "openai")

	runSDK(t, g, "openai", jwtStr, "node", sdkRepoPath(t, "node", "openai.mjs"))

	reqs := up.requests()
	require.Len(t, reqs, 2)
	assert.Equal(t, "POST /v1/chat/completions", reqs[0].Method+" "+reqs[0].Path)
	assert.Equal(t, "GET /v1/models", reqs[1].Method+" "+reqs[1].Path)
	for _, r := range reqs {
		assert.Equal(t, "Bearer "+sdkOpenAIKey, r.Header.Get("Authorization"))
	}
	assertJWTNeverUpstream(t, reqs, jwtStr)
}

func TestSDKE2E_NodeOpenRouter(t *testing.T) {
	requireSDKTooling(t, "node/node_modules")
	up := newSDKUpstream(t)
	g := newSDKGateway(t, up)
	jwtStr := g.session(t, "openrouter")

	runSDK(t, g, "openrouter", jwtStr, "node", sdkRepoPath(t, "node", "openrouter.mjs"))

	reqs := up.requests()
	require.Len(t, reqs, 2)
	assert.Equal(t, "POST /api/v1/chat/completions", reqs[0].Method+" "+reqs[0].Path)
	assert.Equal(t, "GET /api/v1/models", reqs[1].Method+" "+reqs[1].Path)
	for _, r := range reqs {
		assert.Equal(t, "Bearer "+sdkOpenRouterKey, r.Header.Get("Authorization"))
	}
	assertJWTNeverUpstream(t, reqs, jwtStr)
}

func TestSDKE2E_NodeAnthropic(t *testing.T) {
	requireSDKTooling(t, "node/node_modules")
	up := newSDKUpstream(t)
	g := newSDKGateway(t, up)
	jwtStr := g.session(t, "anthropic")

	runSDK(t, g, "anthropic", jwtStr, "node", sdkRepoPath(t, "node", "anthropic.mjs"))

	reqs := up.requests()
	require.Len(t, reqs, 1)
	assert.Equal(t, "POST /v1/messages", reqs[0].Method+" "+reqs[0].Path)
	assert.Equal(t, sdkAnthropicKey, reqs[0].Header.Get("X-Api-Key"))
	assert.Empty(t, reqs[0].Header.Get("Authorization"))
	assertJWTNeverUpstream(t, reqs, jwtStr)
}

func TestSDKE2E_PythonOpenAI(t *testing.T) {
	requireSDKTooling(t, "python/.venv")
	up := newSDKUpstream(t)
	g := newSDKGateway(t, up)
	jwtStr := g.session(t, "openai")

	runSDK(t, g, "openai", jwtStr, sdkRepoPath(t, "python", ".venv", "bin", "python3"), sdkRepoPath(t, "python", "openai_sdk.py"))

	reqs := up.requests()
	require.Len(t, reqs, 2)
	for _, r := range reqs {
		assert.Equal(t, "Bearer "+sdkOpenAIKey, r.Header.Get("Authorization"))
	}
	assertJWTNeverUpstream(t, reqs, jwtStr)
}

// TestSDKE2E_JWTFromEitherHeaderNeverForwarded sends the session token in each
// credential header and in both at once.
func TestSDKE2E_JWTFromEitherHeaderNeverForwarded(t *testing.T) {
	up := newSDKUpstream(t)
	g := newSDKGateway(t, up)
	jwtStr := g.session(t, "openai")
	key := make([]byte, 8)
	_, _ = rand.Read(key)

	cases := map[string]map[string]string{
		"bearer only":    {"Authorization": "Bearer " + jwtStr},
		"x-api-key only": {"X-Api-Key": jwtStr},
		"both":           {"Authorization": "Bearer " + jwtStr, "X-Api-Key": jwtStr},
	}
	for name, headers := range cases {
		t.Run(name, func(t *testing.T) {
			before := len(up.requests())
			req, err := http.NewRequest(http.MethodGet, g.url+"/sdk/openai/v1/models", nil)
			require.NoError(t, err)
			for k, v := range headers {
				req.Header.Set(k, v)
			}
			resp, err := http.DefaultClient.Do(req)
			require.NoError(t, err)
			body, _ := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			require.Equal(t, http.StatusOK, resp.StatusCode, string(body))

			reqs := up.requests()[before:]
			assertJWTNeverUpstream(t, reqs, jwtStr)
			assert.Equal(t, "Bearer "+sdkOpenAIKey, reqs[0].Header.Get("Authorization"))
			assert.Empty(t, reqs[0].Header.Get("X-Api-Key"))
		})
	}
}

func TestInjectAuth_RejectsUnsupportedPlacements(t *testing.T) {
	for _, in := range []string{"body", "cookie", "BODY"} {
		req := httptest.NewRequest(http.MethodPost, "https://api.example/v1", nil)
		err := injectAuth(req, registry.AuthPlacement{In: in, Name: "k"}, []byte("secret"))
		require.Error(t, err, in)
		assert.Empty(t, req.Header.Get("Authorization"), "no silent Bearer fallback for %q", in)
	}
	req := httptest.NewRequest(http.MethodPost, "https://api.example/v1", nil)
	require.NoError(t, injectAuth(req, registry.AuthPlacement{In: "header", Name: "X-Key"}, []byte("secret")))
	assert.Equal(t, "secret", req.Header.Get("X-Key"))
}

// TestSDKE2E_EmptyBearerFallsBackToXAPIKey: an SDK that sends an empty
// Authorization: Bearer next to the real token in x-api-key still authenticates.
func TestSDKE2E_EmptyBearerFallsBackToXAPIKey(t *testing.T) {
	up := newSDKUpstream(t)
	g := newSDKGateway(t, up)
	jwtStr := g.session(t, "openai")
	req, err := http.NewRequest(http.MethodGet, g.url+"/sdk/openai/v1/models", nil)
	require.NoError(t, err)
	req.Header.Set("Authorization", "Bearer ")
	req.Header.Set("X-Api-Key", jwtStr)
	resp, err := http.DefaultClient.Do(req)
	require.NoError(t, err)
	_ = resp.Body.Close()
	require.Equal(t, http.StatusOK, resp.StatusCode)
	assertJWTNeverUpstream(t, up.requests(), jwtStr)
}

// TestSDKE2E_UnsupportedPlacementFailsBeforeUpstream: a route with a body
// placement answers a fixed 500 and nothing reaches the upstream.
func TestSDKE2E_UnsupportedPlacementFailsBeforeUpstream(t *testing.T) {
	up := newSDKUpstream(t)
	g := newSDKGateway(t, up)
	jwtStr := g.session(t, "openai")
	rt, ok := g.h.srv.router.Match(http.MethodGet, "/sdk/openai/v1/models")
	require.True(t, ok)
	rt.AuthPlacement.In = "body"

	req, err := http.NewRequest(http.MethodGet, g.url+"/sdk/openai/v1/models", nil)
	require.NoError(t, err)
	req.Header.Set("Authorization", "Bearer "+jwtStr)
	resp, err := http.DefaultClient.Do(req)
	require.NoError(t, err)
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	assert.Equal(t, http.StatusInternalServerError, resp.StatusCode)
	assert.Contains(t, string(body), "auth_placement_unsupported")
	assert.Empty(t, up.requests())

	// The refusal comes before token verification: even a token that would
	// fail verification gets the placement error, so a verify (and a token use)
	// is never spent on a route that cannot be served.
	req, err = http.NewRequest(http.MethodGet, g.url+"/sdk/openai/v1/models", nil)
	require.NoError(t, err)
	req.Header.Set("Authorization", "Bearer not-a-token")
	resp, err = http.DefaultClient.Do(req)
	require.NoError(t, err)
	body, _ = io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	assert.Equal(t, http.StatusInternalServerError, resp.StatusCode)
	assert.Contains(t, string(body), "auth_placement_unsupported")
}
