package gatewayctl_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/keylatch/keylatch/internal/backend/memory"
	"github.com/keylatch/keylatch/internal/cli"
	"github.com/keylatch/keylatch/internal/connections"
	"github.com/keylatch/keylatch/internal/gateway"
	"github.com/keylatch/keylatch/internal/gatewayctl"
	"github.com/keylatch/keylatch/internal/llmcontext"
	"github.com/keylatch/keylatch/internal/paths"
	"github.com/keylatch/keylatch/internal/ui"
	"github.com/keylatch/keylatch/internal/ui/session"
)

const (
	canaryProviderKey = "sk-or-canary-PROVIDER-KEY-2f6c9e1b"
	upstreamReply     = `{"id":"chatcmpl-from-stub","choices":[]}`
)

// inProcessGateway runs the real gateway server inside the test, reading
// credentials from the same in-memory vault the UI wrote them to. Launching it
// writes the PID file `gateway up` writes, so the service sees it as running.
type inProcessGateway struct {
	env    llmcontext.Lookup
	key    func(bool) ([]byte, error)
	vault  *memory.Backend
	client *http.Client
	// ln is the gateway's socket, held from the start of the test so that no
	// other process can take its port before the gateway serves it.
	ln net.Listener

	mu     sync.Mutex
	cancel context.CancelFunc
	done   chan struct{}
	idle   *exec.Cmd
}

func (g *inProcessGateway) Launch(_ context.Context, _ string) (<-chan error, func(), error) {
	key, _ := g.key(false)
	srv, err := gateway.New(gateway.ServerOptions{
		Listener:           g.ln,
		SigningKey:         key,
		ApprovalsDir:       paths.ApprovalsDir(g.env),
		TokenStorePath:     paths.GatewayTokens(g.env),
		Env:                g.env,
		Vault:              g.vault,
		OverrideHTTPClient: g.client,
		PolicyPath:         paths.Policy(g.env),
	})
	if err != nil {
		return nil, nil, err
	}
	ctx, cancel := context.WithCancel(context.Background())
	g.mu.Lock()
	g.cancel, g.done = cancel, make(chan struct{})
	done := g.done
	g.mu.Unlock()
	exited := make(chan error, 1)
	go func() {
		exited <- srv.Serve(ctx)
		close(done)
	}()
	// The PID file names a separate idle process, as Stop refuses to signal the test itself.
	idle := exec.Command(os.Args[0])
	idle.Env = append(os.Environ(), helperEnv+"=sleep")
	if err := idle.Start(); err != nil {
		cancel()
		return nil, nil, err
	}
	g.mu.Lock()
	g.idle = idle
	g.mu.Unlock()
	return exited, cancel, gateway.WritePID(paths.GatewayPID(g.env), idle.Process.Pid)
}

func (g *inProcessGateway) Terminate(int) error {
	g.mu.Lock()
	cancel, done, idle := g.cancel, g.done, g.idle
	g.mu.Unlock()
	cancel()
	<-done
	_ = idle.Process.Kill()
	_, _ = idle.Process.Wait()
	return nil
}

// recordingTransport keeps every response body the UI server sends, so the
// test can prove what a person looking at the UI could ever see.
type recordingTransport struct {
	mu     sync.Mutex
	bodies []string
}

func (r *recordingTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	resp, err := http.DefaultTransport.RoundTrip(req)
	if err != nil {
		return nil, err
	}
	data, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	resp.Body = io.NopCloser(bytes.NewReader(data))
	r.mu.Lock()
	r.bodies = append(r.bodies, req.Method+" "+req.URL.Path+" "+string(data))
	r.mu.Unlock()
	return resp, nil
}

// uiClient is the browser stand-in: it holds the session and CSRF cookies the
// bootstrap exchange sets, sends the session proof on every request and echoes
// the CSRF token on writes, as web/src/lib/api.ts does.
type uiClient struct {
	t     *testing.T
	base  string
	http  *http.Client
	rec   *recordingTransport
	proof string
}

func (c *uiClient) call(method, path string, body any) (int, []byte) {
	c.t.Helper()
	var rdr io.Reader
	if body != nil {
		raw, _ := json.Marshal(body)
		rdr = bytes.NewReader(raw)
	}
	req, err := http.NewRequest(method, c.base+path, rdr)
	if err != nil {
		c.t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	if c.proof != "" {
		req.Header.Set(session.ProofHeader, c.proof)
	}
	u, _ := url.Parse(c.base)
	for _, ck := range c.http.Jar.Cookies(u) {
		if ck.Name == "kl_csrf" {
			req.Header.Set("X-CSRF-Token", ck.Value)
		}
	}
	resp, err := c.http.Do(req)
	if err != nil {
		c.t.Fatal(err)
	}
	defer resp.Body.Close() //nolint:errcheck
	data, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, data
}

func (c *uiClient) must(method, path string, body any, want int) []byte {
	c.t.Helper()
	status, data := c.call(method, path, body)
	if status != want {
		c.t.Fatalf("%s %s = %d, want %d: %s", method, path, status, want, data)
	}
	return data
}

// TestUIDrivesTheGatewayStoryEndToEnd drives the UI's HTTP API as the web client
// does: choose and check a backend, connect a provider, start the gateway and
// issue a token. A request carrying that token then reaches a stub provider
// with the provider key attached, while no UI response ever shows the key.
//
// The harness is a Go test because the surface under test is the shared API the
// browser UI and the desktop app both call; a browser adds nothing the web
// store and page tests do not already cover.
func TestUIDrivesTheGatewayStoryEndToEnd(t *testing.T) {
	fakeDNS(t, [4]byte{93, 184, 216, 34})
	vault := memory.New()
	gwListener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = gwListener.Close() })
	gwAddr := gwListener.Addr().String()
	env := isolatedEnv(t, map[string]string{"KEYLATCH_GATEWAY_LISTEN": gwAddr})
	key := fixedKey(t)

	var upstreamMu sync.Mutex
	var upstreamAuth, upstreamPath string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamMu.Lock()
		upstreamAuth, upstreamPath = r.Header.Get("Authorization"), r.URL.Path
		upstreamMu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, upstreamReply)
	}))
	defer upstream.Close()
	toStub := &http.Client{Timeout: 5 * time.Second, Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		req.URL.Scheme, req.URL.Host, req.Host = "http", strings.TrimPrefix(upstream.URL, "http://"), strings.TrimPrefix(upstream.URL, "http://")
		return http.DefaultTransport.RoundTrip(req)
	})}

	backends := &fakeBackends{vault: vault}
	approve := &approver{}
	proc := &inProcessGateway{env: env, key: key, vault: vault, client: toStub, ln: gwListener}

	srv, err := ui.New(ui.ServerOptions{
		Bind:       "127.0.0.1:0",
		SigningKey: bytes.Repeat([]byte{7}, 32),
		Scope:      ui.ScopeTokenMinting,
		Env:        env,
		Store:      connections.Store(vault),
		Gateway: func(env llmcontext.Lookup, store connections.Store) ui.GatewayControl {
			return gatewayctl.New(gatewayctl.Options{
				Env: env, Store: store, SigningKey: key, Approve: approve.approve, Backends: backends, Process: proc,
				EnsurePolicy: func() error { return cli.EnsureDefaultPolicy(env) },
				Verify:       func(context.Context, int) (bool, bool) { return true, true },
			})
		},
	})
	if err != nil {
		t.Fatalf("ui.New: %v", err)
	}
	ctx, stop := context.WithCancel(context.Background())
	defer stop()
	ready := make(chan string, 1)
	go func() {
		_ = srv.ServeWithReady(ctx, func(addr string) error { ready <- addr; return nil })
	}()
	base := "http://" + <-ready

	jar, _ := cookiejar.New(nil)
	rec := &recordingTransport{}
	c := &uiClient{t: t, base: base, http: &http.Client{Jar: jar, Transport: rec, Timeout: 20 * time.Second}, rec: rec}

	bootstrap, _, err := srv.MintBootstrapToken()
	if err != nil {
		t.Fatal(err)
	}
	var signedIn struct {
		Proof string `json:"proof"`
	}
	if err := json.Unmarshal(c.must(http.MethodPost, "/__bootstrap", map[string]string{"token": bootstrap}, http.StatusOK), &signedIn); err != nil || signedIn.Proof == "" {
		t.Fatalf("the bootstrap exchange must hand over the session proof: %v", err)
	}
	c.proof = signedIn.Proof

	// Choose and check a vault backend from the list the server offers.
	var offered []struct {
		Name string `json:"name"`
	}
	if err := json.Unmarshal(c.must(http.MethodGet, "/v1/backends", nil, http.StatusOK), &offered); err != nil || len(offered) == 0 {
		t.Fatalf("the server must offer at least one backend: %v %v", offered, err)
	}
	chosen := offered[0].Name
	c.must(http.MethodPut, "/api/backend", map[string]string{"backend": chosen}, http.StatusOK)
	if got := string(c.must(http.MethodGet, "/api/backend", nil, http.StatusOK)); !strings.Contains(got, chosen) {
		t.Errorf("current backend = %s, want %s", got, chosen)
	}
	if got := string(c.must(http.MethodPost, "/api/backend/check", map[string]string{}, http.StatusOK)); !strings.Contains(got, `"ok":true`) {
		t.Errorf("backend check = %s", got)
	}

	// Connect a provider with a canary key.
	c.must(http.MethodPost, "/v1/connect", map[string]string{"provider": "openrouter", "api_key": canaryProviderKey, "backend": chosen}, http.StatusOK)
	if got, _, err := vault.Get(context.Background(), "default/ai/openrouter/api_key"); err != nil || string(got) != canaryProviderKey {
		t.Fatalf("the connect step must store the key in the chosen backend: %q %v", got, err)
	}
	if caps := string(c.must(http.MethodGet, "/api/gateway/capabilities", nil, http.StatusOK)); !strings.Contains(caps, "openrouter.chat.completion") {
		t.Fatalf("capabilities = %s", caps)
	}

	// Start the gateway.
	if got := string(c.must(http.MethodPost, "/api/gateway/start", map[string]string{}, http.StatusOK)); !strings.Contains(got, `"running":true`) {
		t.Fatalf("start = %s", got)
	}
	c.must(http.MethodPost, "/api/gateway/start", map[string]string{}, http.StatusConflict)

	// A refused approval issues nothing; an approved one returns the token once.
	req := map[string]any{"actor": "claude-code", "capabilities": []string{"openrouter.chat.completion"}, "ttl_minutes": 30, "max_uses": 0}
	approve.err = gatewayctl.ErrPresenceUnavailable
	c.must(http.MethodPost, "/api/gateway/tokens", req, http.StatusForbidden)
	approve.err = nil
	var issued struct {
		Token string            `json:"token"`
		ID    string            `json:"id"`
		Env   map[string]string `json:"env"`
	}
	if err := json.Unmarshal(c.must(http.MethodPost, "/api/gateway/tokens", req, http.StatusCreated), &issued); err != nil || issued.Token == "" {
		t.Fatalf("issue: %+v %v", issued, err)
	}
	if issued.Env["KEYLATCH_GATEWAY_URL"] != "http://"+gwAddr {
		t.Errorf("agent settings URL = %q, want http://%s", issued.Env["KEYLATCH_GATEWAY_URL"], gwAddr)
	}
	if len(approve.summaries) != 2 {
		t.Errorf("each issue attempt must reach the human, got %d prompts", len(approve.summaries))
	}

	// The token works through the gateway and the stub provider sees the key.
	callGateway := func(tok string) int {
		r, _ := http.NewRequest(http.MethodPost, issued.Env["KEYLATCH_GATEWAY_URL"]+"/api/openrouter/chat.completion", strings.NewReader(`{"model":"m","messages":[]}`))
		r.Header.Set("Authorization", "Bearer "+tok)
		r.Header.Set("Content-Type", "application/json")
		resp, err := (&http.Client{Timeout: 5 * time.Second}).Do(r)
		if err != nil {
			t.Fatalf("gateway request: %v", err)
		}
		defer resp.Body.Close() //nolint:errcheck
		body, _ := io.ReadAll(resp.Body)
		if resp.StatusCode != http.StatusOK {
			t.Logf("gateway answered %d: %s", resp.StatusCode, body)
		}
		if resp.StatusCode == http.StatusOK && !strings.Contains(string(body), "chatcmpl-from-stub") {
			t.Errorf("the reply did not come from the stub provider: %s", body)
		}
		if strings.Contains(string(body), canaryProviderKey) {
			t.Error("the gateway reply leaked the provider key")
		}
		return resp.StatusCode
	}
	if status := callGateway(issued.Token); status != http.StatusOK {
		t.Fatalf("request with the issued token = %d", status)
	}
	upstreamMu.Lock()
	gotAuth, gotPath := upstreamAuth, upstreamPath
	upstreamMu.Unlock()
	if !strings.Contains(gotAuth, canaryProviderKey) {
		t.Errorf("the stub provider got Authorization %q, want the connected key", gotAuth)
	}
	if strings.Contains(gotAuth, issued.Token) {
		t.Error("the session token must not be forwarded to the provider")
	}
	if gotPath == "" {
		t.Error("the stub provider was not reached")
	}

	// The token appears in exactly one UI response; the list and status never repeat it.
	c.must(http.MethodGet, "/api/gateway/tokens", nil, http.StatusOK)
	c.must(http.MethodGet, "/api/gateway", nil, http.StatusOK)

	// Revoking ends the token, then the gateway stops.
	c.must(http.MethodDelete, "/api/gateway/tokens/"+issued.ID, nil, http.StatusNoContent)
	if status := callGateway(issued.Token); status != http.StatusUnauthorized {
		t.Errorf("a revoked token = %d, want 401", status)
	}
	if got := string(c.must(http.MethodPost, "/api/gateway/stop", map[string]string{}, http.StatusOK)); !strings.Contains(got, `"running":false`) {
		t.Errorf("stop = %s", got)
	}

	rec.mu.Lock()
	defer rec.mu.Unlock()
	tokenSeen := 0
	for _, b := range rec.bodies {
		if strings.Contains(b, canaryProviderKey) {
			t.Errorf("the provider key reached a UI response: %.120s", b)
		}
		if strings.Contains(b, issued.Token) {
			tokenSeen++
		}
	}
	if tokenSeen != 1 {
		t.Errorf("the token must be shown once, in the issue response; seen in %d responses", tokenSeen)
	}
}
