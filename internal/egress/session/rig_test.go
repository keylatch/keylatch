//go:build !windows

package session_test

import (
	"bufio"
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
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/keylatch/keylatch/internal/audit"
	"github.com/keylatch/keylatch/internal/egress/session"
	"github.com/keylatch/keylatch/internal/registry"
	providers "github.com/keylatch/keylatch/templates/providers"
)

// realToken is split so source scanners do not take it for a credential.
var realToken = "sk" + "-ant-oat01-" + strings.Repeat("R", 96)

type fakeAudit struct {
	mu     sync.Mutex
	events []audit.Event
	failOn audit.Action
}

func (f *fakeAudit) failing(a audit.Action) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.failOn = a
}

func (f *fakeAudit) Emit(_ context.Context, e audit.Event) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.failOn != "" && e.Action == f.failOn {
		return audit.ErrUnavailable
	}
	f.events = append(f.events, e)
	return nil
}

func (f *fakeAudit) byAction(a audit.Action) []audit.Event {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []audit.Event
	for _, e := range f.events {
		if e.Action == a {
			out = append(out, e)
		}
	}
	return out
}

func (f *fakeAudit) json() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	b, _ := json.Marshal(f.events)
	return string(b)
}

type fixedResolver struct{}

func (fixedResolver) LookupNetIP(_ context.Context, _, host string) ([]netip.Addr, error) {
	switch host {
	case "api.anthropic.com", "api.openai.com", "registry.test", "other.test":
		return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
	}
	return nil, fmt.Errorf("no such host %s", host)
}

// upstream is a TLS server that stands in for every allowed host.
type upstream struct {
	srv  *httptest.Server
	pool *x509.CertPool
	mu   sync.Mutex
	seen []http.Header
	open atomic.Int64
}

func newUpstream(t *testing.T) *upstream {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: "registry.test"},
		DNSNames:  []string{"api.anthropic.com", "api.openai.com", "registry.test", "other.test"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage:    x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, BasicConstraintsValid: true, IsCA: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	require.NoError(t, err)
	leaf, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	u := &upstream{pool: x509.NewCertPool()}
	u.pool.AddCert(leaf)
	u.srv = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u.mu.Lock()
		u.seen = append(u.seen, r.Header.Clone())
		u.mu.Unlock()
		auth := r.Header.Get("Authorization")
		w.Header().Set("X-Echo", auth)
		_, _ = io.WriteString(w, "auth="+auth+" b64="+b64(strings.TrimPrefix(auth, "Bearer ")))
	}))
	u.srv.Config.ConnState = func(_ net.Conn, st http.ConnState) {
		switch st {
		case http.StateNew:
			u.open.Add(1)
		case http.StateClosed, http.StateHijacked:
			u.open.Add(-1)
		}
	}
	u.srv.TLS = &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}
	u.srv.StartTLS()
	t.Cleanup(u.srv.Close)
	return u
}

func (u *upstream) requests() []http.Header {
	u.mu.Lock()
	defer u.mu.Unlock()
	return append([]http.Header(nil), u.seen...)
}

func embeddedLookup(t *testing.T) session.TemplateLookup {
	t.Helper()
	loaded, err := (&registry.EmbedLoader{FS: providers.EmbeddedFS, Tier: registry.TierCore}).LoadAll(context.Background())
	require.NoError(t, err)
	byName := map[string]registry.ConnectionTemplate{}
	for _, l := range loaded {
		byName[l.Template.Provider] = l.Template
	}
	return func(p string) (registry.ConnectionTemplate, error) {
		if tmpl, ok := byName[p]; ok {
			return tmpl, nil
		}
		return registry.ConnectionTemplate{}, fmt.Errorf("provider %q is not registered", p)
	}
}

// shortDir returns a private directory with a path short enough for a unix socket.
func shortDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "kl")
	require.NoError(t, err)
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return dir
}

type rig struct {
	t       *testing.T
	srv     *session.Server
	up      *upstream
	audit   *fakeAudit
	listen  string
	control string
	info    session.Info
	done    chan session.Stats
}

type rigOptions struct {
	ttl     time.Duration
	maxSubs int
	// openai adds a second credential provider.
	openai bool
	audit  *fakeAudit
}

const policyTemplate = `version: 1
max_substitutions: %d
allow:
  - registry.test
  - api.anthropic.com
credentials:
  - provider: anthropic
    fields:
      oauth_token: %s
`

func newRig(t *testing.T, ro rigOptions) *rig {
	t.Helper()
	dir := shortDir(t)
	tokenFile := filepath.Join(dir, "tok")
	require.NoError(t, os.WriteFile(tokenFile, []byte(realToken+"\n"), 0o600))
	policyFile := filepath.Join(dir, "policy.yaml")
	if ro.maxSubs == 0 {
		ro.maxSubs = 2000
	}
	body := fmt.Sprintf(policyTemplate, ro.maxSubs, tokenFile)
	if ro.openai {
		body = strings.Replace(body, "  - api.anthropic.com\n", "  - api.anthropic.com\n  - api.openai.com\n", 1) +
			"  - provider: openai\n    fields:\n      api_key: " + tokenFile + "\n"
	}
	require.NoError(t, os.WriteFile(policyFile, []byte(body), 0o600))
	lookup := embeddedLookup(t)
	pol, err := session.LoadPolicy(policyFile, session.LoadOptions{Lookup: lookup})
	require.NoError(t, err)

	up := newUpstream(t)
	upAddr := up.srv.Listener.Addr().String()
	fa := ro.audit
	if fa == nil {
		fa = &fakeAudit{}
	}
	r := &rig{t: t, up: up, audit: fa, listen: filepath.Join(dir, "l.sock"), control: filepath.Join(dir, "c.sock"), done: make(chan session.Stats, 1)}
	srv, err := session.New(session.Options{
		Policy: pol, Listen: r.listen, Control: r.control, Audit: r.audit, Lookup: lookup,
		Resolver: fixedResolver{}, UpstreamRoots: up.pool, AllowPrivate: []string{"127.0.0.1/32"}, TTL: ro.ttl,
		Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "tcp", upAddr)
		},
	})
	require.NoError(t, err)
	r.srv = srv
	ctx, cancel := context.WithCancel(context.Background())
	go func() { r.done <- srv.Serve(ctx) }()
	t.Cleanup(func() {
		cancel()
		select {
		case st := <-r.done:
			r.done <- st
		case <-time.After(5 * time.Second):
			t.Error("the server did not stop")
		}
	})
	resp, err := session.Call(context.Background(), r.control, session.Request{Method: session.MethodSession})
	require.NoError(t, err)
	require.NoError(t, resp.Decode(&r.info))
	return r
}

func (r *rig) call(req session.Request) session.Response {
	r.t.Helper()
	resp, err := session.Call(context.Background(), r.control, req)
	require.NoError(r.t, err)
	return resp
}

func (r *rig) stats() session.Stats {
	r.t.Helper()
	var st session.Stats
	require.NoError(r.t, r.call(session.Request{Method: session.MethodStats}).Decode(&st))
	return st
}

func (r *rig) sessionPool() *x509.CertPool {
	pool := x509.NewCertPool()
	require.True(r.t, pool.AppendCertsFromPEM([]byte(r.info.CAPEM)))
	return pool
}

// guest is one client connection through the session socket.
type guest struct {
	t    *testing.T
	conn net.Conn
	br   *bufio.Reader
}

func (r *rig) dial() *guest {
	r.t.Helper()
	c, err := net.Dial("unix", r.listen)
	require.NoError(r.t, err)
	r.t.Cleanup(func() { _ = c.Close() })
	return &guest{t: r.t, conn: c, br: bufio.NewReader(c)}
}

// connect sends CONNECT and returns the status line's code.
func (g *guest) connect(target string) int {
	g.t.Helper()
	_, err := fmt.Fprintf(g.conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", target, target)
	require.NoError(g.t, err)
	_ = g.conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	resp, err := http.ReadResponse(g.br, &http.Request{Method: http.MethodConnect})
	require.NoError(g.t, err)
	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, resp.Body)
	}
	return resp.StatusCode
}

type bufConn struct {
	net.Conn
	r *bufio.Reader
}

func (c *bufConn) Read(p []byte) (int, error) { return c.r.Read(p) }

// secure runs TLS over the tunnel, trusting pool for serverName.
func (g *guest) secure(serverName string, pool *x509.CertPool) *secured {
	g.t.Helper()
	tc := tls.Client(&bufConn{Conn: g.conn, r: g.br}, &tls.Config{ServerName: serverName, RootCAs: pool, NextProtos: []string{"http/1.1"}, MinVersion: tls.VersionTLS12})
	_ = g.conn.SetDeadline(time.Now().Add(5 * time.Second))
	require.NoError(g.t, tc.Handshake())
	_ = g.conn.SetDeadline(time.Time{})
	return &secured{t: g.t, conn: tc, br: bufio.NewReader(tc), host: serverName}
}

type secured struct {
	t    *testing.T
	conn net.Conn
	br   *bufio.Reader
	host string
}

func (s *secured) get(path string, hdr map[string]string) (*http.Response, string) {
	s.t.Helper()
	return s.do(http.MethodGet, path, hdr)
}

func (s *secured) do(method, path string, hdr map[string]string) (*http.Response, string) {
	s.t.Helper()
	req, err := http.NewRequest(method, "https://"+s.host+path, nil)
	require.NoError(s.t, err)
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	_ = s.conn.SetDeadline(time.Now().Add(5 * time.Second))
	require.NoError(s.t, req.Write(s.conn))
	resp, err := http.ReadResponse(s.br, req)
	require.NoError(s.t, err)
	body, err := io.ReadAll(resp.Body)
	require.NoError(s.t, err)
	_ = resp.Body.Close()
	return resp, string(body)
}
