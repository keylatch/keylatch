//go:build !windows

package control

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keylatch/keylatch/internal/audit"
	"github.com/keylatch/keylatch/internal/backend"
	"github.com/keylatch/keylatch/internal/config"
	"github.com/keylatch/keylatch/internal/connections"
	"github.com/keylatch/keylatch/internal/exitcode"
	"github.com/keylatch/keylatch/internal/placeholder"
	"github.com/keylatch/keylatch/internal/policy/enforce"
	"github.com/keylatch/keylatch/internal/policy/mint"
	"github.com/keylatch/keylatch/internal/providermint"
	"github.com/keylatch/keylatch/internal/registry"
)

// This file holds what the GCP, Azure and OAuth end-to-end tests share: a
// daemon whose minted credentials come from provider stand-ins, a TLS stand-in
// for the APIs the token is swapped toward, a helper child, and a driver that
// makes requests through a run's forwarder the way a child's HTTP client does.

// mintedSpec describes one daemon for a minting connection.
type mintedSpec struct {
	connection string
	// policy is the connection's mint policy; nil leaves it without one.
	policy *config.MintPolicy
	// configFields and secretFields are what the connection has stored.
	configFields map[string]string
	secretFields map[string]string
	endpoints    providermint.Endpoints
	// hosts are the names the stand-in upstream's certificate covers.
	hosts []string
	// lease, when set, makes sessions end that long after their last renewal.
	lease time.Duration
	// decide and approve, when set, are the daemon's policy engine and approver.
	decide  func(context.Context, enforce.Request) enforce.Decision
	approve Approver
}

// standIn is a provider that issues tokens for the daemon to mint.
type standIn interface {
	// issued is the number of tokens issued so far.
	issued() int
	// token is the n-th token issued, counting from 1.
	token(n int) string
}

// shiftClock is the daemon's clock: real time plus an offset the test moves.
// Provider stand-ins date their tokens in real time, so the two agree.
type shiftClock struct {
	mu    sync.Mutex
	shift time.Duration
}

func (c *shiftClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return time.Now().Add(c.shift)
}

func (c *shiftClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.shift += d
}

// fieldStore is the connection's stored credential store.
type fieldStore struct {
	mu    sync.Mutex
	m     map[string][]byte
	reads int
}

func (s *fieldStore) Get(ctx context.Context, path string) ([]byte, backend.Meta, error) {
	if err := ctx.Err(); err != nil {
		return nil, backend.Meta{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.reads++
	v, ok := s.m[path]
	if !ok {
		return nil, backend.Meta{}, backend.ErrNotFound
	}
	return append([]byte(nil), v...), backend.Meta{}, nil
}

func (s *fieldStore) Set(context.Context, string, []byte, backend.Meta) error { return nil }
func (s *fieldStore) List(context.Context, string) ([]backend.Entry, error)   { return nil, nil }
func (s *fieldStore) Delete(context.Context, string) error                    { return nil }

func (s *fieldStore) readCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.reads
}

// upstreamHit is one request the stand-in API received.
type upstreamHit struct {
	Host, Method, URI, Authorization, Body string
}

// standInAPI is the TLS server the daemon's egress reaches in place of the
// provider's API hosts. It answers every request with what it received, so a
// response shows what the daemon sent upstream.
type standInAPI struct {
	pool *x509.CertPool
	srv  *httptest.Server

	mu   sync.Mutex
	hits []upstreamHit
}

func newStandInAPI(t *testing.T, names []string) *standInAPI {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "stand-in api"}, DNSNames: names,
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign, BasicConstraintsValid: true, IsCA: true,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	require.NoError(t, err)
	leaf, err := x509.ParseCertificate(der)
	require.NoError(t, err)

	api := &standInAPI{pool: x509.NewCertPool()}
	api.pool.AddCert(leaf)
	api.srv = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		auth := r.Header.Get("Authorization")
		api.mu.Lock()
		api.hits = append(api.hits, upstreamHit{Host: r.Host, Method: r.Method, URI: r.RequestURI, Authorization: auth, Body: string(body)})
		api.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("X-Saw-Authorization", auth)
		_ = json.NewEncoder(w).Encode(map[string]string{"saw": auth, "path": r.URL.Path})
	}))
	api.srv.TLS = &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}
	api.srv.StartTLS()
	t.Cleanup(api.srv.Close)
	return api
}

func (a *standInAPI) seen() []upstreamHit {
	a.mu.Lock()
	defer a.mu.Unlock()
	return append([]upstreamHit(nil), a.hits...)
}

// authSeen is the Authorization header of each request, in order.
func (a *standInAPI) authSeen() []string {
	var out []string
	for _, h := range a.seen() {
		out = append(out, h.Authorization)
	}
	return out
}

// mintedFixture is a daemon that mints GCP, Azure or OAuth tokens through
// placeholder sessions, with every outside party replaced by a stand-in.
type mintedFixture struct {
	env   map[string]string
	audit *recordingAudit
	mgr   *placeholder.Manager
	clock *shiftClock
	api   *standInAPI
	store *fieldStore

	mu    sync.Mutex
	creds []*providermint.Session
}

func startMintedDaemon(t *testing.T, spec mintedSpec) *mintedFixture {
	t.Helper()
	initRegistry(t)
	tmpl, err := registry.Get(spec.connection)
	require.NoError(t, err)

	f := &mintedFixture{audit: &recordingAudit{}, clock: &shiftClock{}, store: &fieldStore{m: map[string][]byte{}}}
	f.api = newStandInAPI(t, spec.hosts)
	for name, v := range spec.configFields {
		f.store.m[connections.ConfigFieldPath("default", tmpl.Category, spec.connection, name)] = []byte(v)
	}
	for name, v := range spec.secretFields {
		f.store.m[connections.SecretFieldPath("default", tmpl.Category, spec.connection, name)] = []byte(v)
	}
	cfg := config.Default()
	if spec.policy != nil {
		cfg.Connections = map[string]config.ConnectionPolicy{spec.connection: {Mint: spec.policy}}
	}

	f.mgr, err = placeholder.NewManager(placeholder.Config{
		Resolver: unusedResolver{t}, Audit: f.audit, Lease: spec.lease,
		Upstream: placeholder.Upstream{Roots: f.api.pool, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, network, f.api.srv.Listener.Addr().String())
		}},
	})
	require.NoError(t, err)
	t.Cleanup(f.mgr.Close)

	dir, err := os.MkdirTemp("/tmp", "kl")
	require.NoError(t, err)
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	f.env = map[string]string{"KEYLATCH_CONFIG_DIR": dir + "/state", "KEYLATCH_SOCKET": dir + "/s/k.sock"}
	startServer(t, f.env, Config{
		Env: lookupOf(f.env), Binary: "/bin/true", Placeholders: f.mgr, Audit: f.audit,
		Decide: spec.decide, Approve: spec.approve,
		// The wire request carries no provider scope, so the opener reads one from
		// the request's permissions to let a test ask for more than the policy
		// allows. The daemon's own opener passes none and mints the policy's.
		Mint: func(ctx context.Context, kind Kind, rr *RunRequest) (placeholder.Credential, error) {
			tmpl, err := registry.Get(rr.Connection)
			if err != nil {
				return nil, err
			}
			scope, err := providermint.ParseScope(tmpl.Provider, rr.Permissions)
			if err != nil {
				return nil, err
			}
			cred, err := providermint.Open(ctx, providermint.Request{
				Store: f.store, Template: tmpl, Config: cfg, Connection: rr.Connection, Namespace: "default",
				Caller: mint.CallerKind(kind), Scope: scope, Audit: f.audit, Endpoints: spec.endpoints, Now: f.clock.Now,
			})
			if err != nil {
				return nil, err
			}
			f.mu.Lock()
			f.creds = append(f.creds, cred)
			f.mu.Unlock()
			return cred, nil
		},
	})
	return f
}

func (f *mintedFixture) connect(t *testing.T) *Client {
	t.Helper()
	c, err := NewClient(lookupOf(f.env))
	require.NoError(t, err)
	return c
}

func (f *mintedFixture) credentials() []*providermint.Session {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]*providermint.Session(nil), f.creds...)
}

func (f *mintedFixture) auditJSON() string {
	f.audit.mu.Lock()
	defer f.audit.mu.Unlock()
	b, _ := json.Marshal(f.audit.events)
	return string(b)
}

// count is the number of audit events of an action whose extra fields match
// every key of want.
func (f *mintedFixture) count(action audit.Action, want map[string]any) int {
	f.audit.mu.Lock()
	defer f.audit.mu.Unlock()
	n := 0
	for _, e := range f.audit.events {
		if e.Action != action {
			continue
		}
		match := true
		for k, v := range want {
			if fmt.Sprint(e.Extra[k]) != fmt.Sprint(v) {
				match = false
			}
		}
		if match {
			n++
		}
	}
	return n
}

// requireNoneOf fails for every secret that appears in any of the texts.
func requireNoneOf(t *testing.T, texts map[string]string, secrets ...string) {
	t.Helper()
	for name, text := range texts {
		for _, s := range secrets {
			if s != "" && strings.Contains(text, s) {
				t.Errorf("a secret value (%d bytes, starting %q) appears in the %s", len(s), s[:min(len(s), 12)], name)
			}
		}
	}
}

// reply is what a request through a run's forwarder got back.
type reply struct {
	status int
	header http.Header
	body   string
}

// mintedRun is one run session opened on the daemon, with a forwarder to its
// proxy and the CA a child would trust.
type mintedRun struct {
	t     *testing.T
	f     *mintedFixture
	c     *Client
	sess  *Session
	http  *http.Client
	stop  func()
	ended bool
}

func (f *mintedFixture) startRun(t *testing.T, connection string, permissions ...string) *mintedRun {
	t.Helper()
	c := f.connect(t)
	resp, err := c.RunSession(RunRequest{Connection: connection, Command: []string{"true"}, Permissions: permissions})
	require.NoError(t, err)
	require.True(t, resp.OK, "%+v", resp)
	require.NotNil(t, resp.Session)
	c.SetRun(resp.Session.RunID)
	r := &mintedRun{t: t, f: f, c: c, sess: resp.Session}
	r.http, r.stop = f.proxiedClient(t, c, resp.Session)
	t.Cleanup(r.end)
	return r
}

// proxiedClient is an HTTP client that reaches the session's proxy through a
// new forwarder and trusts the session CA, as the child's client does.
func (f *mintedFixture) proxiedClient(t *testing.T, c *Client, sess *Session) (*http.Client, func()) {
	t.Helper()
	addr, userinfo, stop, err := c.ForwardHTTPProxy(sess.ProxyID)
	require.NoError(t, err)
	user, pass, _ := strings.Cut(userinfo, ":")
	roots := x509.NewCertPool()
	require.True(t, roots.AppendCertsFromPEM([]byte(sess.CAPEM)))
	return &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{
		Proxy:             http.ProxyURL(&url.URL{Scheme: "http", User: url.UserPassword(user, pass), Host: addr}),
		TLSClientConfig:   &tls.Config{RootCAs: roots},
		DisableKeepAlives: true,
	}}, stop
}

// placeholder is the value the child holds for the access token.
func (r *mintedRun) placeholder() string {
	r.t.Helper()
	s, ok := r.f.mgr.Get(r.sess.ProxyID)
	require.True(r.t, ok, "the session is gone")
	v, ok := s.Placeholders()[providermint.AccessTokenField]
	require.True(r.t, ok)
	return v
}

func (r *mintedRun) session() *placeholder.Session {
	r.t.Helper()
	s, ok := r.f.mgr.Get(r.sess.ProxyID)
	require.True(r.t, ok, "the session is gone")
	return s
}

// do sends one request; a non-empty token goes in Authorization as a Bearer.
func (r *mintedRun) do(method, target, token, body string) (reply, error) {
	return doRequest(r.http, method, target, token, body)
}

func (r *mintedRun) get(target string) (reply, error) {
	return r.do(http.MethodGet, target, r.placeholder(), "")
}

func doRequest(client *http.Client, method, target, token, body string) (reply, error) {
	req, err := http.NewRequest(method, target, strings.NewReader(body))
	if err != nil {
		return reply{}, err
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := client.Do(req)
	if err != nil {
		return reply{}, err
	}
	defer func() { _ = resp.Body.Close() }()
	data, _ := io.ReadAll(resp.Body)
	return reply{status: resp.StatusCode, header: resp.Header, body: string(data)}, nil
}

// end ends the run the way the client does when its child exits.
func (r *mintedRun) end() {
	if r.ended {
		return
	}
	r.ended = true
	_ = r.c.EndSession(r.sess.ProxyID)
	r.stop()
}

// providerCase is what the scenarios below need to know about a provider.
type providerCase struct {
	connection string
	// start returns a daemon and the stand-in that backs it.
	start func(t *testing.T) (*mintedFixture, standIn)
	// bound and unbound are URLs on a host the token goes to and on one it does
	// not.
	bound, unbound string
	// secrets are the stored values that must never reach a child.
	secrets func(f *mintedFixture) []string
}

// runSwapAtEgress proves the token is swapped in toward a bound host, only
// then, and that an unbound host is refused.
func runSwapAtEgress(t *testing.T, pc providerCase) {
	f, st := pc.start(t)
	run := f.startRun(t, pc.connection)
	assert.Zero(t, st.issued(), "a session mints lazily, at the first request that needs the token")

	got, err := run.get(pc.bound)
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, got.status, got.body)
	assert.Equal(t, []string{"Bearer " + st.token(1)}, f.api.authSeen(), "the upstream sees the real token")
	assert.Equal(t, 1, st.issued())

	_, err = run.get(pc.unbound)
	require.Error(t, err, "a host the token is not bound to is refused")
	assert.Equal(t, 1, f.count(audit.ActionEgressDenied, map[string]any{"reason": "not_bound"}))
	assert.Len(t, f.api.seen(), 1, "the refused request reached no upstream")
	assert.Equal(t, 1, st.issued())

	requireNoneOf(t, map[string]string{"audit": f.auditJSON(), "response": got.body}, append(pc.secrets(f), st.token(1))...)
}

// runMasksResponse proves a response that carries the real token reaches the
// child with the placeholder in its place.
func runMasksResponse(t *testing.T, pc providerCase) {
	f, st := pc.start(t)
	run := f.startRun(t, pc.connection)
	ph := run.placeholder()

	got, err := run.get(pc.bound)
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, got.status, got.body)
	real := st.token(1)
	require.Equal(t, []string{"Bearer " + real}, f.api.authSeen(), "the stand-in did receive the real token and echoes it")
	assert.Contains(t, got.body, ph, "the body carries the placeholder in place of the token")
	assert.Equal(t, "Bearer "+ph, got.header.Get("X-Saw-Authorization"), "so does the header")
	requireNoneOf(t, map[string]string{"body": got.body, "headers": fmt.Sprint(got.header)}, real)
}

// runRenewal proves the daemon mints a second token when the first is about to
// expire, the upstream sees it, and the child's placeholder does not change.
func runRenewal(t *testing.T, pc providerCase) {
	f, st := pc.start(t)
	run := f.startRun(t, pc.connection)
	ph := run.placeholder()

	first, err := run.get(pc.bound)
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, first.status)
	_, err = run.get(pc.bound)
	require.NoError(t, err)
	assert.Equal(t, 1, st.issued(), "a token with plenty of life left is reused")

	f.clock.Advance(59 * time.Minute)
	second, err := run.get(pc.bound)
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, second.status, second.body)
	assert.Equal(t, 2, st.issued(), "a token about to expire is replaced")
	assert.Equal(t, []string{"Bearer " + st.token(1), "Bearer " + st.token(1), "Bearer " + st.token(2)}, f.api.authSeen())
	assert.Equal(t, ph, run.placeholder(), "the child's placeholder is the same for the whole session")
	assert.Contains(t, second.body, ph)
	requireNoneOf(t, map[string]string{"first": first.body, "second": second.body, "audit": f.auditJSON()}, st.token(1), st.token(2))
	assert.Equal(t, 2, f.count(audit.ActionMint, nil), "two mints and no release yet")
}

// runEndOfRun proves the credential is closed when the run ends: nothing
// serves the old placeholder, the end is audited and the credential is wiped.
func runEndOfRun(t *testing.T, pc providerCase) {
	f, st := pc.start(t)
	run := f.startRun(t, pc.connection)
	_, err := run.get(pc.bound)
	require.NoError(t, err)
	require.Equal(t, 1, st.issued())
	old := run.placeholder()

	run.end()
	_, ok := f.mgr.Get(run.sess.ProxyID)
	assert.False(t, ok, "the session is gone")

	fresh, stop := f.proxiedClient(t, f.connect(t), run.sess)
	defer stop()
	_, err = doRequest(fresh, http.MethodGet, pc.bound, old, "")
	assert.Error(t, err, "the old placeholder is refused through a new forwarder")
	assert.Len(t, f.api.seen(), 1, "nothing more reached the upstream")
	assert.Equal(t, 1, st.issued())

	assert.Equal(t, 1, f.count(audit.ActionMint, map[string]any{"reason": "released"}))
	creds := f.credentials()
	require.Len(t, creds, 1)
	_, err = creds[0].Value(context.Background(), providermint.AccessTokenField)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "closed")
	assert.Equal(t, 1, st.issued(), "a closed credential does not mint")
	requireNoneOf(t, map[string]string{"audit": f.auditJSON()}, st.token(1))
}

// childReport is what the helper child sends back on its stdout.
type childReport struct {
	Environ []string `json:"environ"`
	// Discovery holds the raw answers of the credential endpoint the child asked.
	Discovery map[string]string `json:"discovery"`
	Token     string            `json:"token"`
	// File is the content of the token file the environment names.
	File  string      `json:"file"`
	Calls []childCall `json:"calls"`
}

type childCall struct {
	URL    string `json:"url"`
	Status int    `json:"status"`
	Body   string `json:"body"`
	Saw    string `json:"saw"`
	Err    string `json:"err"`
}

func (r childReport) env(name string) string {
	for _, kv := range r.Environ {
		if v, ok := strings.CutPrefix(kv, name+"="); ok {
			return v
		}
	}
	return ""
}

// TestMintedChild is the process `run` starts in the minted tests. It reads its
// credential the way the provider's tools do (environment, metadata endpoint,
// identity endpoint, token file), calls the URLs it is given with it, and
// reports everything it received.
func TestMintedChild(t *testing.T) {
	if os.Getenv("HELPER_MINTED_CHILD") != "1" {
		return
	}
	rep := childReport{Environ: os.Environ(), Discovery: map[string]string{}}
	client := &http.Client{Timeout: 10 * time.Second}
	fetch := func(target string, header map[string]string) string {
		req, _ := http.NewRequest(http.MethodGet, target, nil)
		for k, v := range header {
			req.Header.Set(k, v)
		}
		resp, err := client.Do(req)
		if err != nil {
			return "error: " + err.Error()
		}
		defer func() { _ = resp.Body.Close() }()
		body, _ := io.ReadAll(resp.Body)
		return fmt.Sprintf("%d %s %s", resp.StatusCode, resp.Header.Get("Metadata-Flavor"), body)
	}
	fromJSON := func(answer string) string {
		_, body, _ := strings.Cut(answer, " ")
		_, body, _ = strings.Cut(body, " ")
		var v struct {
			AccessToken string `json:"access_token"`
		}
		_ = json.Unmarshal([]byte(body), &v)
		return v.AccessToken
	}

	switch os.Getenv("HELPER_PROVIDER") {
	case "gcp":
		host := os.Getenv("GCE_METADATA_HOST")
		rep.Discovery["token"] = fetch("http://"+host+"/computeMetadata/v1/instance/service-accounts/default/token", map[string]string{"Metadata-Flavor": "Google"})
		rep.Discovery["ping"] = fetch("http://"+os.Getenv("GCE_METADATA_IP")+"/", map[string]string{"Metadata-Flavor": "Google"})
		rep.Token = fromJSON(rep.Discovery["token"])
		data, _ := os.ReadFile(os.Getenv("CLOUDSDK_AUTH_ACCESS_TOKEN_FILE"))
		rep.File = string(data)
	case "azure":
		answer := fetch(os.Getenv("IDENTITY_ENDPOINT")+"?resource="+url.QueryEscape(os.Getenv("HELPER_RESOURCE"))+"&api-version=2019-08-01",
			map[string]string{"X-IDENTITY-HEADER": os.Getenv("IDENTITY_HEADER")})
		rep.Discovery["token"] = answer
		rep.Token = fromJSON(answer)
	default:
		rep.Token = os.Getenv("OAUTH_ACCESS_TOKEN")
	}

	if ms := os.Getenv("HELPER_SLEEP_MS"); ms != "" {
		var n int
		_, _ = fmt.Sscan(ms, &n)
		time.Sleep(time.Duration(n) * time.Millisecond)
	}
	for _, target := range strings.Fields(os.Getenv("HELPER_URLS")) {
		call := childCall{URL: target}
		req, _ := http.NewRequest(http.MethodGet, target, nil)
		req.Header.Set("Authorization", "Bearer "+rep.Token)
		resp, err := client.Do(req)
		if err != nil {
			call.Err = err.Error()
		} else {
			body, _ := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			call.Status, call.Body, call.Saw = resp.StatusCode, string(body), resp.Header.Get("X-Saw-Authorization")
		}
		rep.Calls = append(rep.Calls, call)
	}
	out, _ := json.Marshal(rep)
	fmt.Printf("REPORT %s\n", out)
	os.Exit(0)
}

// runMintedChild runs the helper child through the thin client, as
// `keylatch run <connection> -- <child>`. The child's own environment holds a
// credential of its own for the provider that the run must replace.
func runMintedChild(t *testing.T, f *mintedFixture, connection, provider string, env map[string]string) (rep childReport, stdout, stderr string) {
	t.Helper()
	if runtime.GOOS != "linux" {
		// Only Linux Go reads SSL_CERT_FILE, which is how the child trusts the
		// session CA; the placeholder runtime is supported on Linux only.
		t.Skip("placeholder runtime is Linux-only")
	}
	t.Setenv("HELPER_MINTED_CHILD", "1")
	t.Setenv("HELPER_PROVIDER", provider)
	t.Setenv("HTTPS_PROXY", "http://127.0.0.1:1")
	for k, v := range env {
		t.Setenv(k, v)
	}
	var out, errOut strings.Builder
	code, handled := Handle(context.Background(), lookupOf(f.env),
		[]string{"run", connection, "--", os.Args[0], "-test.run=^TestMintedChild$"}, IO{Out: &out, ErrOut: &errOut})
	require.True(t, handled, "the daemon did not handle the run")
	require.Zero(t, code, "stdout=%q stderr=%q", out.String(), errOut.String())
	for _, line := range strings.Split(out.String(), "\n") {
		if raw, ok := strings.CutPrefix(line, "REPORT "); ok {
			require.NoError(t, json.Unmarshal([]byte(raw), &rep))
			return rep, out.String(), errOut.String()
		}
	}
	t.Fatalf("the child sent no report: stdout=%q stderr=%q", out.String(), errOut.String())
	return
}

// requireRefused fails unless resp is the daemon refusing a run on policy
// grounds with a message that contains want.
func requireRefused(t *testing.T, resp Response, want string) {
	t.Helper()
	require.False(t, resp.OK, "the run was served: %+v", resp)
	assert.Equal(t, CodeRefused, resp.Code, resp.Error)
	assert.Equal(t, exitcode.PolicyDeny, resp.ExitCode)
	assert.Contains(t, resp.Error, want)
}

// requireNothingMinted fails if a refused run reached a provider, read the
// store or wrote a mint audit event.
func requireNothingMinted(t *testing.T, f *mintedFixture, st standIn) {
	t.Helper()
	assert.Zero(t, st.issued(), "a refused run minted a token")
	assert.Zero(t, f.store.readCount(), "a refused run read the stored credentials")
	assert.Zero(t, f.count(audit.ActionMint, nil), "a refused run wrote a mint event")
}

// refusedRun asks the daemon for a run and returns its answer.
func refusedRun(t *testing.T, f *mintedFixture, connection string, permissions ...string) Response {
	t.Helper()
	resp, err := f.connect(t).RunSession(RunRequest{Connection: connection, Command: []string{"true"}, Permissions: permissions})
	require.NoError(t, err)
	return resp
}
