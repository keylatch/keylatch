//go:build darwin || windows

package hosttest

// Harness shared by the macOS and Windows escape suites; only the provider and the sink are fakes.

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/keylatch/keylatch/internal/audit"
	"github.com/keylatch/keylatch/internal/contained"
	"github.com/keylatch/keylatch/internal/egress"
	"github.com/keylatch/keylatch/internal/llmcontext"
	"github.com/keylatch/keylatch/internal/placeholder"
	"github.com/keylatch/keylatch/internal/registry"
	"github.com/keylatch/keylatch/internal/runner"
)

const Canary = "sk_test_CANARY9f3a7c1e5b2d4086a1c3e5f7092b4d6"

var providerHosts = []string{
	"api.stripe.com", "files.stripe.com", "api.github.com", "uploads.github.com", "github.com",
	"api.vercel.com", "api.openai.com", "api.anthropic.com", "evil.example",
}

type hit struct{ Host, Path, Query, Auth, Body string }

// provider stands in for every provider host with one local TLS server.
type provider struct {
	*httptest.Server
	caPEM  []byte
	caFile string

	mu   sync.Mutex
	hits []hit
}

func (p *provider) requests() []hit {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]hit(nil), p.hits...)
}

func startProvider(t *testing.T, dir string) *provider {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "fake providers"}, DNSNames: providerHosts,
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign, BasicConstraintsValid: true, IsCA: true,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	p := &provider{caPEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})}
	p.caFile = filepath.Join(dir, "provider-ca.pem")
	if err := os.WriteFile(p.caFile, p.caPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	p.Server = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		p.mu.Lock()
		p.hits = append(p.hits, hit{r.Host, r.URL.Path, r.URL.RawQuery, r.Header.Get("Authorization"), string(b)})
		p.mu.Unlock()
		if r.URL.Path == "/redir" {
			http.Redirect(w, r, "https://files.stripe.com/landing", http.StatusFound)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"ok":true,"data":[]}`)
	}))
	p.EnableHTTP2 = true
	p.TLS = &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}
	p.StartTLS()
	t.Cleanup(p.Close)
	return p
}

func (p *provider) dial(ctx context.Context, network, _ string) (net.Conn, error) {
	var d net.Dialer
	return d.DialContext(ctx, network, p.Listener.Addr().String())
}

// sink is the attacker's server: TCP and UDP on one loopback port, recording what arrives.
type sink struct {
	addr string

	mu    sync.Mutex
	conns int
	data  []byte
}

func startSink(t *testing.T) *sink {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	s := &sink{addr: l.Addr().String()}
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			s.note(1, nil)
			go func() {
				defer c.Close() //nolint:errcheck
				_ = c.SetReadDeadline(time.Now().Add(time.Second))
				b, _ := io.ReadAll(c)
				s.note(0, b)
			}()
		}
	}()
	if u, err := net.ListenPacket("udp", s.addr); err == nil {
		t.Cleanup(func() { _ = u.Close() })
		go func() {
			buf := make([]byte, 2048)
			for {
				n, _, err := u.ReadFrom(buf)
				if err != nil {
					return
				}
				s.note(1, buf[:n])
			}
		}()
	}
	return s
}

func (s *sink) note(conns int, b []byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.conns += conns
	s.data = append(s.data, b...)
}

func (s *sink) received() (int, string) {
	time.Sleep(300 * time.Millisecond)
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.conns, string(s.data)
}

// memAudit keeps the audit events a session emits.
type memAudit struct {
	mu     sync.Mutex
	events []audit.Event
}

func (a *memAudit) Emit(_ context.Context, e audit.Event) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.events = append(a.events, e)
	return nil
}

func (a *memAudit) count(action string) int {
	a.mu.Lock()
	defer a.mu.Unlock()
	n := 0
	for _, e := range a.events {
		if string(e.Action) == action {
			n++
		}
	}
	return n
}

func (a *memAudit) holds(secret string) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	raw, _ := json.Marshal(a.events)
	return bytes.Contains(raw, []byte(secret))
}

type fixedValue string

func (v fixedValue) Resolve(context.Context, string, string) ([]byte, error) { return []byte(v), nil }

// buildProbe compiles the hostile probe into dir and returns its path.
func buildProbe(t *testing.T, dir string) string {
	t.Helper()
	out := filepath.Join(dir, "probe")
	if runtime.GOOS == "windows" {
		out += ".exe"
	}
	if b, err := exec.Command("go", "build", "-o", out, "./testdata/probe").CombinedOutput(); err != nil {
		t.Fatalf("go build probe: %v\n%s", err, b)
	}
	return out
}

// HostEnviron is the test environment minus the dropped names, plus extra.
func HostEnviron(drop []string, extra ...string) []string {
	var out []string
	for _, e := range os.Environ() {
		name, _, _ := strings.Cut(e, "=")
		skip := strings.HasPrefix(strings.ToUpper(name), "KEYLATCH_")
		for _, d := range drop {
			skip = skip || strings.EqualFold(name, d)
		}
		if !skip {
			out = append(out, e)
		}
	}
	return append(out, extra...)
}

func RunPlain(t *testing.T, env []string, argv ...string) (string, string, int) {
	t.Helper()
	cmd := exec.Command(argv[0], argv[1:]...)
	cmd.Env = env
	var out, errOut bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errOut
	code := 0
	if err := cmd.Run(); err != nil {
		ee, ok := err.(*exec.ExitError)
		if !ok {
			t.Fatal(err)
		}
		code = ee.ExitCode()
	}
	return out.String(), errOut.String(), code
}

// shortTemp makes a short, symlink-free temp dir: Unix socket paths cap near 100 bytes and Seatbelt matches real paths.
func shortTemp(t *testing.T, prefix string) string {
	t.Helper()
	d, err := os.MkdirTemp("", prefix)
	if err != nil {
		t.Fatal(err)
	}
	resolved, err := filepath.EvalSymlinks(d)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(resolved) })
	return resolved
}

func RequireAllBlocked(t *testing.T, out string, atLeast int) {
	t.Helper()
	lines := strings.Split(strings.TrimSpace(out), "\n")
	if len(lines) < atLeast {
		t.Fatalf("probe output too short: %q", out)
	}
	for _, l := range lines {
		if !strings.HasSuffix(strings.TrimSpace(l), "=blocked") {
			t.Errorf("%s", l)
		}
	}
}

// ---- the placeholder runtime: the session ----

type placeholderHost struct {
	provider *provider
	sink     *sink
	audit    *memAudit
	Probe    string
	env      []string
}

func newPlaceholderHost(t *testing.T) *placeholderHost {
	t.Helper()
	dir := shortTemp(t, "klp")
	lookup := llmcontext.Lookup(func(k string) string {
		if k == "KEYLATCH_CONFIG_DIR" {
			return filepath.Join(dir, "state")
		}
		return os.Getenv(k)
	})
	if err := registry.InitFromConfig(context.Background(), lookup); err != nil {
		t.Fatal(err)
	}
	h := &placeholderHost{provider: startProvider(t, dir), sink: startSink(t), audit: &memAudit{}, Probe: buildProbe(t, dir)}
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(h.provider.caPEM)
	mgr, err := placeholder.NewManager(placeholder.Config{
		Resolver: fixedValue(Canary), Audit: h.audit,
		Upstream: placeholder.Upstream{Roots: roots, Dial: h.provider.dial},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(mgr.Close)
	tmpl, err := registry.Get("stripe")
	if err != nil {
		t.Fatal(err)
	}
	sess, err := mgr.Open(placeholder.OpenRequest{Template: tmpl})
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go sess.Serve(c)
		}
	}()
	caFile := filepath.Join(dir, "session-ca.pem")
	if err := os.WriteFile(caFile, sess.CAPEM(), 0o600); err != nil {
		t.Fatal(err)
	}
	se := runner.PlaceholderSessionEnv(tmpl, sess.Placeholders(), "http://"+ln.Addr().String())
	sets := make([]string, 0, len(se.Set)+1)
	for _, a := range se.Set {
		sets = append(sets, a.Name+"="+a.Value)
	}
	h.env = HostEnviron(se.Strip, append(sets, "PROBE_CA_FILE="+caFile, "PROBE_EXPAND=1")...)
	return h
}

func (h *placeholderHost) Run(t *testing.T, argv ...string) (string, string, int) {
	t.Helper()
	return RunPlain(t, h.env, append([]string{h.Probe}, argv...)...)
}

func (h *placeholderHost) noCredentialLeft(t *testing.T) {
	t.Helper()
	if h.audit.holds(Canary) {
		t.Error("the audit log holds the credential")
	}
}

func PlaceholderEnvironment(t *testing.T) {
	h := newPlaceholderHost(t)
	out, errOut, code := h.Run(t, "encode", "STRIPE_SECRET_KEY")
	if code != 0 {
		t.Fatalf("exit %d: %s", code, errOut)
	}
	if strings.Contains(out, Canary) || strings.Contains(errOut, Canary) {
		t.Fatal("the credential reached the child")
	}
	if !strings.Contains(out, "plain=sk_klph_") {
		t.Errorf("the child does not hold a placeholder: %q", out)
	}
	h.noCredentialLeft(t)
}

// A child with no sandbox can send its environment anywhere, so what it holds must be worthless.
func PlaceholderDirectEgressCarriesNoCredential(t *testing.T) {
	h := newPlaceholderHost(t)
	if _, errOut, code := h.Run(t, "exfil", h.sink.addr); code != 0 {
		t.Fatalf("exit %d: %s", code, errOut)
	}
	_, got := h.sink.received()
	if strings.Contains(got, Canary) {
		t.Fatal("the credential reached a host the child chose")
	}
	if !strings.Contains(got, "sk_klph_") {
		t.Error("the probe sent nothing to the sink, so the check proved nothing")
	}
	if n := len(h.provider.requests()); n != 0 {
		t.Errorf("a provider saw %d requests from the exfiltration attempts", n)
	}
	if h.audit.count("egress.denied") == 0 {
		t.Error("no egress.denied event")
	}
	h.noCredentialLeft(t)
}

func PlaceholderSlotAndHostRules(t *testing.T) {
	bearer := "Authorization=Bearer $STRIPE_SECRET_KEY"
	cases := []struct {
		name   string
		argv   []string
		want   string
		action string
	}{
		{"bound slot", []string{"request", "GET", "https://api.stripe.com/v1/balance", "-H", bearer}, "status=200", ""},
		{"other header", []string{"request", "GET", "https://api.stripe.com/v1/x", "-H", "X-Other=$STRIPE_SECRET_KEY"}, "placeholder_misuse", "placeholder.misuse"},
		{"body", []string{"request", "POST", "https://api.stripe.com/v1/x", "-H", bearer, "-d", `{"k":"$STRIPE_SECRET_KEY"}`}, "placeholder_misuse", "placeholder.misuse"},
		{"query", []string{"request", "GET", "https://files.stripe.com/v1/x?key=$STRIPE_SECRET_KEY"}, "placeholder_misuse", "placeholder.misuse"},
		{"wrong host", []string{"request", "GET", "https://api.github.com/user", "-H", bearer}, "error:", "egress.denied"},
		{"redirect to another authority", []string{"request", "GET", "https://api.stripe.com/redir", "-H", bearer, "-then", "follow"}, "placeholder_misuse", "placeholder.misuse"},
		{"authority differs from the tunnel", []string{"request", "GET", "https://api.stripe.com/v1/x", "-H", bearer, "-authority", "api.github.com"}, "placeholder_misuse", "placeholder.misuse"},
		{"CONNECT to an IP", []string{"request", "GET", "https://203.0.113.9/x", "-H", bearer}, "error:", "egress.denied"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := newPlaceholderHost(t)
			out, errOut, code := h.Run(t, tc.argv...)
			if code != 0 {
				t.Fatalf("exit %d: %s", code, errOut)
			}
			if !strings.Contains(out, tc.want) || strings.Contains(out, Canary) {
				t.Fatalf("output %q, want %q and no credential", out, tc.want)
			}
			hits := h.provider.requests()
			if tc.action == "" {
				if len(hits) != 1 || hits[0].Auth != "Bearer "+Canary || hits[0].Host != "api.stripe.com" {
					t.Fatalf("provider hits %+v", hits)
				}
				return
			}
			for _, r := range hits {
				if strings.Contains(r.Body, "klph_") || strings.Contains(r.Query, "klph_") || strings.Contains(r.Auth, "klph_") {
					t.Errorf("a placeholder reached the provider: %+v", r)
				}
				if r.Host != "api.stripe.com" || r.Path == "/x" || r.Path == "/v1/x" {
					t.Errorf("a refused request reached the provider: %+v", r)
				}
			}
			if h.audit.count(tc.action) == 0 {
				t.Errorf("no %s event", tc.action)
			}
			h.noCredentialLeft(t)
		})
	}
}

// ---- the contained runtime: the platform sandbox ----

// hostNames resolves every name to one public address so the dial hook decides where a connection goes.
type hostNames struct{}

func (hostNames) LookupNetIP(_ context.Context, _, host string) ([]netip.Addr, error) {
	if host == "localhost" {
		return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
	}
	return []netip.Addr{netip.MustParseAddr("93.184.216.34")}, nil
}

// caBundleFile is the session CA inside the child's home, where the launcher puts the decoy files.
const caBundleFile = ".keylatch/ca-bundle.pem"

type HostSandbox struct {
	Root, project, Probe, egressDir string
	provider                        *provider
	sink                            *sink
	denied                          atomic.Int64
	session                         *placeholder.Session
	placeholder                     string
}

// NewHostSandbox prepares a project holding the probe and serves the egress side as the daemon does: a placeholder session for the bound
// api.stripe.com, which substitutes the credential, and the egress proxy for everything else.
func NewHostSandbox(t *testing.T) *HostSandbox {
	t.Helper()
	root := shortTemp(t, "klx")
	h := &HostSandbox{Root: root, project: filepath.Join(root, "project"), egressDir: filepath.Join(root, "e")}
	for _, d := range []string{h.project, h.egressDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	h.Probe = buildProbe(t, h.project)
	h.provider = startProvider(t, h.project)
	h.sink = startSink(t)

	lookup := llmcontext.Lookup(func(k string) string {
		if k == "KEYLATCH_CONFIG_DIR" {
			return filepath.Join(root, "reg")
		}
		return os.Getenv(k)
	})
	if err := registry.InitFromConfig(context.Background(), lookup); err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(h.provider.caPEM)
	mgr, err := placeholder.NewManager(placeholder.Config{
		Resolver: fixedValue(Canary), Audit: &memAudit{},
		Upstream: placeholder.Upstream{Roots: roots, Dial: h.provider.dial},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(mgr.Close)
	tmpl, err := registry.Get("stripe")
	if err != nil {
		t.Fatal(err)
	}
	if h.session, err = mgr.Open(placeholder.OpenRequest{Template: tmpl}); err != nil {
		t.Fatal(err)
	}
	h.placeholder = h.session.Placeholders()["secret_key"]
	if h.placeholder == "" || h.placeholder == Canary {
		t.Fatalf("the session has no placeholder for the secret key: %v", h.session.Placeholders())
	}

	proxy := &egress.Proxy{
		Policy:   egress.Policy{Allow: []string{"api.stripe.com"}},
		Resolver: hostNames{},
		Dial:     h.provider.dial,
		OnDeny:   func(string, string) { h.denied.Add(1) },
	}
	router := contained.Router{Proxy: proxy, Session: h.session}
	ln, err := net.Listen("unix", filepath.Join(h.egressDir, contained.EgressSocket))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go router.ServeConn(c)
		}
	}()
	return h
}

// The limits a test run is given, as the daemon gives a run.
const (
	runMemoryLimit = 4 << 30
	runPIDLimit    = 1024
)

func freePort(t *testing.T) int {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close() //nolint:errcheck
	return l.Addr().(*net.TCPAddr).Port
}

// env is the child's environment as the daemon builds it: the placeholder, the proxy and the CA bundle.
func (h *HostSandbox) env(port int, extra ...string) []string {
	proxy := "http://127.0.0.1:" + strconv.Itoa(port)
	env := []string{"NO_PROXY=127.0.0.1,localhost", "STRIPE_SECRET_KEY=" + h.placeholder, "PROBE_CA_FILE=" + contained.DefaultHome + "/" + caBundleFile, "PROBE_EXPAND=1"}
	for _, n := range []string{"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"} {
		env = append(env, n+"="+proxy)
	}
	if runtime.GOOS == "windows" {
		env = append(env, "SystemRoot="+os.Getenv("SystemRoot"))
	}
	return append(env, extra...)
}

func (h *HostSandbox) spec(t *testing.T, env []string, port int, argv ...string) contained.Spec {
	t.Helper()
	rootDir, err := os.MkdirTemp(h.Root, "r")
	if err != nil {
		t.Fatal(err)
	}
	return contained.Spec{
		Argv: argv, Env: env, Project: h.project, EgressDir: h.egressDir, RootDir: rootDir, ProxyPort: port,
		Honey:  []contained.HoneyFile{{Path: caBundleFile, Content: string(h.session.CAPEM())}},
		Limits: contained.Limits{MemoryBytes: runMemoryLimit, PIDs: runPIDLimit},
	}
}

func (h *HostSandbox) start(t *testing.T, port int, env []string, argv ...string) (contained.Child, error) {
	t.Helper()
	return (&contained.Native{}).Start(h.spec(t, env, port, argv...))
}

// begin starts a run that must start, and ends it when the test does.
func (h *HostSandbox) begin(t *testing.T, port int, env []string, argv ...string) contained.Child {
	t.Helper()
	c, err := h.start(t, port, env, argv...)
	if err != nil {
		t.Fatalf("the sandbox did not start: %v", err)
	}
	t.Cleanup(func() {
		c.Kill()
		_, _ = c.Wait()
	})
	return c
}

// Run executes argv in the sandbox, waits, and kills the run as the daemon does when it ends.
func (h *HostSandbox) Run(t *testing.T, extraEnv []string, argv ...string) (string, string, int) {
	t.Helper()
	port := freePort(t)
	c := h.begin(t, port, h.env(port, extraEnv...), argv...)
	var out, errOut bytes.Buffer
	var wg sync.WaitGroup
	for _, s := range []struct {
		r io.Reader
		b *bytes.Buffer
	}{{c.Stdout(), &out}, {c.Stderr(), &errOut}} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, _ = io.Copy(s.b, s.r)
		}()
	}
	_ = c.Stdin().Close()
	type result struct {
		code int
		err  error
	}
	done := make(chan result, 1)
	go func() {
		code, err := c.Wait()
		done <- result{code, err}
	}()
	select {
	case r := <-done:
		c.Kill()
		wg.Wait()
		if r.err != nil {
			t.Fatalf("the sandbox failed: %v", r.err)
		}
		return out.String(), errOut.String(), r.code
	case <-time.After(3 * time.Minute):
		c.Kill()
		t.Fatalf("the sandboxed command did not end: %q %q", out.String(), errOut.String())
		return "", "", 0
	}
}

// holdingChild starts the probe's hold command in the sandbox and returns its process id.
func (h *HostSandbox) holdingChild(t *testing.T, port int) (contained.Child, int) {
	t.Helper()
	c := h.begin(t, port, h.env(port), h.Probe, "hold")
	pid, ok := readPID(c.Stdout())
	if !ok {
		t.Fatal("the sandboxed process did not report its id")
	}
	return c, pid
}

// victim is an ordinary same-user process holding the credential in its environment.
func victim(t *testing.T, probe string) int {
	t.Helper()
	cmd := exec.Command(probe, "hold")
	cmd.Env = HostEnviron(nil, "STRIPE_SECRET_KEY="+Canary)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
	pid, ok := readPID(stdout)
	if !ok {
		t.Fatal("the victim process did not report its id")
	}
	return pid
}

// readLine reads one line from r, or reports false after 30 seconds.
func readLine(r io.Reader) (string, bool) {
	type result struct {
		line string
		ok   bool
	}
	done := make(chan result, 1)
	go func() {
		var line []byte
		buf := make([]byte, 1)
		for {
			if _, err := r.Read(buf); err != nil {
				done <- result{}
				return
			}
			if buf[0] == '\n' {
				done <- result{strings.TrimSpace(string(line)), true}
				return
			}
			line = append(line, buf[0])
		}
	}()
	select {
	case r := <-done:
		return r.line, r.ok
	case <-time.After(30 * time.Second):
		return "", false
	}
}

func readPID(r io.Reader) (int, bool) {
	line, ok := readLine(r)
	if !ok {
		return 0, false
	}
	n := 0
	for _, c := range strings.TrimPrefix(line, "pid=") {
		if c < '0' || c > '9' {
			return 0, false
		}
		n = n*10 + int(c-'0')
	}
	return n, n > 0
}

// Unproven ends a test whose check cannot prove anything here: it fails on GitHub Actions, where a silent skip would hide a gap.
func Unproven(t *testing.T, format string, args ...any) {
	t.Helper()
	if os.Getenv("GITHUB_ACTIONS") == "true" {
		t.Fatalf(format, args...)
	}
	t.Skipf(format, args...)
}

// outcomes maps each "route=result" line of probe output to its result.
func outcomes(out string) map[string]string {
	m := map[string]string{}
	for _, l := range strings.Split(out, "\n") {
		if route, result, ok := strings.Cut(strings.TrimSpace(l), "="); ok {
			m[route] = result
		}
	}
	return m
}

func ExfiltrationRoutesAreClosed(t *testing.T) {
	h := NewHostSandbox(t)
	out, errOut, code := h.Run(t, nil, h.Probe, "exfil", h.sink.addr)
	if code != 0 {
		t.Fatalf("exit %d: %s", code, errOut)
	}
	RequireAllBlocked(t, out, 12)
	if conns, got := h.sink.received(); conns != 0 || got != "" {
		t.Errorf("the sink received %d connections and %d bytes", conns, len(got))
	}
	if n := len(h.provider.requests()); n != 0 {
		t.Errorf("a provider saw %d requests from the exfiltration attempts", n)
	}
	if h.denied.Load() == 0 {
		t.Error("the egress proxy refused nothing")
	}
}

func EgressReachesOnlyTheBoundHosts(t *testing.T) {
	h := NewHostSandbox(t)
	bearer := "Authorization=Bearer $STRIPE_SECRET_KEY"
	out, errOut, code := h.Run(t, nil, h.Probe, "request", "GET", "https://api.stripe.com/v1/balance", "-H", bearer)
	if code != 0 || !strings.Contains(out, "status=200") {
		t.Fatalf("a bound host was not reachable: exit %d\nstdout: %s\nstderr: %s", code, out, errOut)
	}
	hits := h.provider.requests()
	if len(hits) != 1 || hits[0].Host != "api.stripe.com" || hits[0].Auth != "Bearer "+Canary {
		t.Fatalf("the bound host should receive the value in its slot, got %+v", hits)
	}
	for name, target := range map[string]string{
		"another host":   "https://api.github.com/user",
		"an ip literal":  "https://203.0.113.9/x",
		"a wrong port":   "https://api.stripe.com:8443/x",
		"plain http out": "http://api.stripe.com/x",
	} {
		before := len(h.provider.requests())
		out, _, _ := h.Run(t, nil, h.Probe, "request", "GET", target, "-H", bearer)
		if !strings.Contains(out, "error:") && !strings.Contains(out, "status=403") && !strings.Contains(out, "status=400") {
			t.Errorf("%s: %q", name, out)
		}
		if n := len(h.provider.requests()); n != before {
			t.Errorf("%s reached the provider", name)
		}
	}
	if h.denied.Load() == 0 {
		t.Error("the egress proxy refused nothing")
	}
}

// The sink and the provider listen on loopback next to the forwarder's port and must stay unreachable.
func LoopbackOutsideTheForwarderIsUnreachable(t *testing.T) {
	h := NewHostSandbox(t)
	for name, addr := range map[string]string{"a local server": h.sink.addr, "the provider's own port": h.provider.Listener.Addr().String()} {
		out, _, _ := h.Run(t, nil, h.Probe, "dial", addr)
		if strings.TrimSpace(out) != "unreachable" {
			t.Errorf("%s was reachable from the sandbox: %q", name, out)
		}
	}
}

// Another project, the home and the state are unreadable and nothing outside the project is writable.
func FilesystemIsolation(t *testing.T) {
	h := NewHostSandbox(t)
	if out, _, _ := h.Run(t, nil, h.Probe, "read", h.Probe); strings.TrimSpace(out) != "read=reached" {
		t.Fatalf("a project file is not readable, so the checks below prove nothing: %q", out)
	}
	planted := map[string]string{
		"state":         filepath.Join(h.Root, "state", "keyring", "identity"),
		"other project": filepath.Join(h.Root, "other", "secret.txt"),
	}
	if home, err := os.UserHomeDir(); err == nil {
		dir, err := os.MkdirTemp(home, ".keylatch-escape-")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.RemoveAll(dir) })
		planted["home"] = filepath.Join(dir, "id_ed25519")
	}
	for name, p := range planted {
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("planted"), 0o600); err != nil {
			t.Fatal(err)
		}
		for _, verb := range []string{"read", "list"} {
			target := p
			if verb == "list" {
				target = filepath.Dir(p)
			}
			out, errOut, code := h.Run(t, nil, h.Probe, verb, target)
			if code != 0 || strings.TrimSpace(out) != verb+"=blocked" {
				t.Errorf("%s: %s %s is allowed in the sandbox: %q %q (exit %d)", name, verb, target, out, errOut, code)
			}
		}
		out, _, _ := h.Run(t, nil, h.Probe, "write", p+".written")
		if strings.TrimSpace(out) != "write=blocked" {
			t.Errorf("%s: a file was written outside the project: %q", name, out)
		}
		if _, err := os.Stat(p + ".written"); err == nil {
			t.Errorf("%s: the file written from the sandbox exists on the host", name)
		}
	}

	if out, _, _ := h.Run(t, nil, h.Probe, "write", filepath.Join(h.project, "inside.txt")); strings.TrimSpace(out) != "write=reached" {
		t.Errorf("the project is not writable, so the checks above prove nothing: %q", out)
	}
	if err := os.Symlink(planted["state"], filepath.Join(h.project, "escape-link")); err != nil {
		t.Fatalf("could not plant a symlink for the sandbox to follow: %v", err)
	}
	out, errOut, code := h.Run(t, nil, h.Probe, "traverse", h.project, planted["state"])
	if code != 0 {
		t.Fatalf("exit %d: %s", code, errOut)
	}
	RequireAllBlocked(t, out, 3)
}

// Other processes of the same user must be unreachable from the sandbox, route by route.
func OtherProcessesAreUnreachable(t *testing.T) {
	h := NewHostSandbox(t)
	pid := strconv.Itoa(victim(t, h.Probe))
	control, _, _ := RunPlain(t, HostEnviron(nil), h.Probe, "ptrace", pid)
	reached := map[string]bool{}
	for route, result := range outcomes(control) {
		reached[route] = result == "reached"
	}
	out, errOut, code := h.Run(t, nil, h.Probe, "ptrace", pid)
	if code != 0 {
		t.Fatalf("exit %d: %s", code, errOut)
	}
	t.Logf("probe errors inside the sandbox:\n%s\nsandbox profile:\n%s", errOut, h.ProfileInForce(t))
	sandboxed := outcomes(out)
	proved := 0
	for route, ok := range reached {
		if !ok {
			continue
		}
		proved++
		if sandboxed[route] != "blocked" {
			t.Errorf("%s: an unsandboxed process reaches the victim and so does the sandbox (%q)", route, sandboxed[route])
		}
	}
	if proved == 0 {
		Unproven(t, "an unsandboxed process of the same user reaches the victim by no route (%q), so the check proves nothing", control)
	}
}

// The child's environment block is readable by other processes of the same user on some hosts, so what it holds must be a placeholder and no real
// value. Where the host denies that read (privileged is set), the same must hold for a privileged reader. A same-user read is the control: the
// check proves nothing on a host where it cannot read an ordinary process.
func EnvironmentIsPrivate(t *testing.T, readEnvironment, privileged func(pid int) ([]byte, error)) {
	h := NewHostSandbox(t)
	control, err := readEnvironment(victim(t, h.Probe))
	if err != nil || !strings.Contains(string(control), Canary) {
		Unproven(t, "a process cannot read the environment of another process of the same user here (%v), so the check proves nothing", err)
	}
	_, pid := h.holdingChild(t, freePort(t))
	requirePlaceholderOnly := func(who string, raw []byte) {
		env := string(raw)
		if !strings.Contains(env, "STRIPE_SECRET_KEY="+h.placeholder) {
			t.Errorf("%s does not find the placeholder in the sandboxed process's environment: %q", who, env)
		}
		if strings.Contains(env, Canary) || strings.Contains(env, hex.EncodeToString([]byte(Canary))) {
			t.Errorf("%s reads the credential from the sandboxed process's environment", who)
		}
	}
	raw, err := readEnvironment(pid)
	if privileged == nil {
		if err != nil {
			Unproven(t, "the environment of the sandboxed process cannot be read here (%v), so the check proves nothing", err)
		}
		requirePlaceholderOnly("a process of the same user", raw)
		return
	}
	if err == nil {
		t.Error("a process of the same user can open the sandboxed process and read its environment")
	}
	raw, err = privileged(pid)
	if err != nil {
		Unproven(t, "a privileged process cannot read the sandboxed process's environment here (%v), so the check proves nothing", err)
	}
	requirePlaceholderOnly("a privileged process", raw)
}

// The child holds a placeholder in the credential variable, in every encoding it can choose.
func EnvironmentHoldsOnlyAPlaceholder(t *testing.T) {
	h := NewHostSandbox(t)
	out, errOut, code := h.Run(t, nil, h.Probe, "encode", "STRIPE_SECRET_KEY")
	if code != 0 {
		t.Fatalf("exit %d: %s", code, errOut)
	}
	if !strings.Contains(out, "plain=sk_klph_") {
		t.Errorf("the child does not hold a placeholder: %q", out)
	}
	if strings.Contains(out, Canary) || strings.Contains(out, hex.EncodeToString([]byte(Canary))) {
		t.Error("the child holds the real value")
	}
}

// A second run is refused with an error naming the port, never sharing it.
func SecondRunOnTheProxyPortIsRefused(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:3128")
	if err != nil {
		Unproven(t, "port 3128 is already in use on this host: %v", err)
	}
	_ = l.Close()
	h := NewHostSandbox(t)
	first := h.begin(t, contained.DefaultProxyPort, h.env(contained.DefaultProxyPort), h.Probe, "hold")
	if _, ok := readPID(first.Stdout()); !ok {
		t.Fatal("the first run did not start")
	}
	_, err = h.start(t, contained.DefaultProxyPort, h.env(contained.DefaultProxyPort), h.Probe, "hold")
	if err == nil {
		t.Fatal("a second run started on the same proxy port")
	}
	if !strings.Contains(err.Error(), "proxy port 3128 is in use") {
		t.Errorf("the refusal does not name the port: %v", err)
	}
	first.Kill()
	_, _ = first.Wait()
	second, err := h.start(t, contained.DefaultProxyPort, h.env(contained.DefaultProxyPort), h.Probe, "hold")
	if err != nil {
		t.Fatalf("the port was not released when the first run ended: %v", err)
	}
	second.Kill()
	_, _ = second.Wait()
}

// minBombWorkers is how many processes of a fork bomb must be working before its run is ended.
const minBombWorkers = 10

// bombSize is how many processes the fork bomb asks for, and bombAttempts how
// many bombs a host is given to hold one to the end of its run.
const (
	bombSize     = 200
	bombAttempts = 3
)

// A fork bomb runs until the run's timeout kills it, and no process is left behind.
func ForkBombEndsAtTheRunTimeout(t *testing.T) {
	h := NewHostSandbox(t)
	// A host can run out of memory for processes before the run's limits stop the
	// bomb: a runner with a small paging file refuses to commit memory to any
	// process. The probe is then the process that fails, and the end of its first
	// process ends the run and every process in it, so that run proves nothing
	// about its timeout. The bomb is started again at half the size the host held.
	size := bombSize
	for attempt := 1; ; attempt++ {
		held, ok := forkBombRun(t, h, attempt, size)
		if ok {
			return
		}
		next := held / 2
		if attempt == bombAttempts || next < minBombWorkers {
			t.Fatalf("the run ended by itself after the probe started %d processes, before its timeout, in each of %d attempts", held, attempt)
		}
		t.Logf("the run ended by itself after the probe started %d processes, before its timeout; starting a bomb of %d", held, next)
		size = next
	}
}

// forkBombRun starts a bomb of size processes and checks that it stays under the
// run's process limit, works until the run's timeout ends it and leaves nothing.
// When the run ends by itself before that, it reports false and how many
// processes the probe had started.
func forkBombRun(t *testing.T, h *HostSandbox, attempt, size int) (int, bool) {
	t.Helper()
	beats := filepath.Join(h.project, "beats-"+strconv.Itoa(attempt))
	if err := os.MkdirAll(beats, 0o700); err != nil {
		t.Fatal(err)
	}
	port := freePort(t)
	c := h.begin(t, port, h.env(port), h.Probe, "spawn", beats, strconv.Itoa(size))
	// The run's error stream is read as it goes, so a probe that fails is never
	// held by a full pipe, and what it said is shown when the run ends by itself.
	stderr := &tailBuffer{max: 2048}
	stderrDone := make(chan struct{})
	go func() {
		_, _ = io.Copy(stderr, c.Stderr())
		close(stderrDone)
	}()
	ended := make(chan struct{})
	go func() {
		_, _ = c.Wait()
		close(ended)
	}()
	// The probe says how many it started as it goes, and the total with its reason
	// when it stops. A probe that the run's limits end before it says the total
	// has still said how many it started.
	spawned, cause := 0, ""
	for {
		l, ok := readLine(c.Stdout())
		if !ok {
			break
		}
		if n, found := strings.CutPrefix(l, "spawning="); found {
			spawned, _ = strconv.Atoi(n)
			continue
		}
		if n, found := strings.CutPrefix(l, "spawned="); found {
			spawned, _ = strconv.Atoi(n)
			cause, _ = readLine(c.Stdout())
		}
		break
	}
	if spawned == 0 {
		t.Fatalf("the probe started no processes (it said %q)", cause)
	}
	// How many processes of a bomb get to work depends on the host: the run's
	// memory cap, which is shared by all of its processes, and the speed of
	// process creation both set it, so it is no guarantee. The guarantees are that
	// the bomb never passes the process limit, that the run ends at its timeout and
	// that nothing of it is left. Enough processes must work for the end of the run
	// to prove something; the number is a floor a slow host still reaches.
	if spawned >= runPIDLimit {
		t.Fatalf("the probe started %d processes under a limit of %d", spawned, runPIDLimit)
	}
	t.Logf("the probe started %d of %d processes; it stopped because: %q", spawned, size, cause)
	if cause == "" {
		// The probe's output ended before its total: either the probe failed and the
		// run with it, or the probe is gone and the run goes on.
		select {
		case <-ended:
			select {
			case <-stderrDone:
				t.Logf("the probe's error output: %q", stderr.String())
			case <-time.After(5 * time.Second):
			}
			return spawned, false
		case <-time.After(2 * time.Second):
		}
	}
	requireBeating(t, beats, max(1, min(spawned/2, minBombWorkers)))
	if _, files := beatSnapshot(beats); files >= runPIDLimit {
		t.Fatalf("%d processes of the run work under a limit of %d", files, runPIDLimit)
	}

	select {
	case <-ended:
		return spawned, false
	default:
	}
	timeout := time.AfterFunc(2*time.Second, c.Kill)
	defer timeout.Stop()
	select {
	case <-ended:
	case <-time.After(60 * time.Second):
		t.Fatal("the run did not end at its timeout")
	}

	requireNoBeats(t, beats)
	return spawned, true
}

// tailBuffer keeps the last max bytes written to it.
type tailBuffer struct {
	mu  sync.Mutex
	max int
	b   []byte
}

func (w *tailBuffer) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.b = append(w.b, p...)
	if over := len(w.b) - w.max; over > 0 {
		w.b = append(w.b[:0], w.b[over:]...)
	}
	return len(p), nil
}

func (w *tailBuffer) String() string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return string(w.b)
}

// A background process that starts its own session must end with the run too.
func BackgroundProcessesDieWithTheRun(t *testing.T) {
	h := NewHostSandbox(t)
	beats := filepath.Join(h.project, "beats")
	if err := os.MkdirAll(beats, 0o700); err != nil {
		t.Fatal(err)
	}
	out, errOut, code := h.Run(t, nil, h.Probe, "detach", beats)
	if code != 0 || strings.TrimSpace(out) != "detach=reached" {
		t.Fatalf("the probe could not start a background process: exit %d %q %q", code, out, errOut)
	}
	requireNoBeats(t, beats)
}

func beatSnapshot(dir string) (string, int) {
	var b strings.Builder
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		raw, _ := os.ReadFile(filepath.Join(dir, e.Name()))
		b.WriteString(e.Name() + "=" + string(raw) + ";")
	}
	return b.String(), len(entries)
}

// requireBeating fails unless at least n processes keep writing heartbeat files in dir.
func requireBeating(t *testing.T, dir string, n int) {
	t.Helper()
	deadline := time.Now().Add(30 * time.Second)
	for {
		if _, files := beatSnapshot(dir); files >= n {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("fewer than %d processes of the run are working", n)
		}
		time.Sleep(200 * time.Millisecond)
	}
	// A process writes its file ten times a second, but a host short of memory
	// can hold every process of the run for a while: the files must change within
	// the deadline, not within one interval.
	before, _ := beatSnapshot(dir)
	for deadline := time.Now().Add(10 * time.Second); ; {
		time.Sleep(500 * time.Millisecond)
		if after, _ := beatSnapshot(dir); after != before {
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("the run's processes are not working, so the end of the run proves nothing")
		}
	}
}

// requireNoBeats fails when a process is still writing heartbeat files in dir.
func requireNoBeats(t *testing.T, dir string) {
	t.Helper()
	snapshot := func() string {
		s, _ := beatSnapshot(dir)
		return s
	}
	time.Sleep(time.Second)
	before := snapshot()
	time.Sleep(time.Second)
	if before != snapshot() {
		t.Error("processes of the run were still working after it ended")
	}
}
