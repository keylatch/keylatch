package brokerd

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/json"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keylatch/keylatch/internal/audit"
	"github.com/keylatch/keylatch/internal/brokerd/keys"
	"github.com/keylatch/keylatch/internal/callerkind"
	"github.com/keylatch/keylatch/internal/connections"
	"github.com/keylatch/keylatch/internal/control"
	"github.com/keylatch/keylatch/internal/placeholder"
	"github.com/keylatch/keylatch/internal/policy"
	"github.com/keylatch/keylatch/internal/policy/connpolicy"
	"github.com/keylatch/keylatch/internal/registry"
	"github.com/keylatch/keylatch/internal/runner"
)

const (
	realStripeKey = "sk_test_REALKEYVALUE0123456789abcdefgh"
	realDBSecret  = "stored-database-password-0123456789"
	sessUID       = 4242
)

type sessAudit struct {
	mu     sync.Mutex
	events []audit.Event
}

func (a *sessAudit) Emit(_ context.Context, e audit.Event) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.events = append(a.events, e)
	return nil
}

type sessWorld struct {
	srv *Server
	p   *partition
	log *sessAudit
}

func newSessWorld(t *testing.T, mutate func(*Server)) *sessWorld {
	t.Helper()
	h, err := keys.Open(t.TempDir(), bytes.Repeat([]byte{9}, 48), false)
	require.NoError(t, err)
	t.Cleanup(h.Close)
	require.NoError(t, registry.InitFromConfig(context.Background(), func(string) string { return "" }))
	log := &sessAudit{}
	srv, err := New(Config{Version: "test", StateRoot: t.TempDir(), Keys: h, Audit: log, Binary: "keylatch"})
	require.NoError(t, err)
	if mutate != nil {
		mutate(srv)
	}
	p, err := srv.partition(context.Background(), sessUID)
	require.NoError(t, err)
	t.Cleanup(srv.closeSessions)
	return &sessWorld{srv: srv, p: p, log: log}
}

// allowHost accepts a policy that lets a host caller (a process outside any
// agent scope, which the broker never classifies as human) use the connections
// at the placeholder and adapter runtimes.
func (w *sessWorld) allowHost(t *testing.T, connections ...string) {
	t.Helper()
	files := map[string][]byte{"policy.json": defaultRules(t)}
	for _, c := range connections {
		files["policy.d/"+c+".json"] = []byte(`{"schema_version":2,"connection":"` + c + `","default":"deny","callers":{"host":{"allow":true,"runtimes":["placeholder","adapter"]},"human":{"allow":true},"agent":"deny","service":"deny"}}`)
	}
	require.NoError(t, w.p.policy.Accept(files, "test"))
}

// defaultRules is the rules file `keylatch policy init` writes.
func defaultRules(t *testing.T) []byte {
	t.Helper()
	rules := filepath.Join(t.TempDir(), "policy.json")
	now := time.Unix(1_800_000_000, 0).UTC()
	require.NoError(t, policy.Save(rules, policy.Policy{SchemaVersion: 1, Mode: policy.ModeEnforcing, DefaultDeny: true, Rules: []policy.Rule{}, CreatedAt: now, UpdatedAt: now}))
	body, err := os.ReadFile(rules)
	require.NoError(t, err)
	return body
}

func (w *sessWorld) seed(t *testing.T, connection, field, value string) {
	t.Helper()
	tmpl, err := registry.Get(connection)
	require.NoError(t, err)
	_, err = w.p.store.Put(context.Background(), connections.SecretFieldPath("default", tmpl.Category, connection, field), []byte(value))
	require.NoError(t, err)
}

// call sends one request through the partition's control server as a user
// process and returns the connection after the first response frame.
func (w *sessWorld) call(t *testing.T, req control.Request) (control.Response, net.Conn, *bufio.Reader) {
	t.Helper()
	return w.callAs(t, sessUID, req)
}

func (w *sessWorld) callAs(t *testing.T, uid uint32, req control.Request) (control.Response, net.Conn, *bufio.Reader) {
	t.Helper()
	server, client := net.Pipe()
	t.Cleanup(func() { _ = client.Close() })
	go func() {
		defer func() { _ = server.Close() }()
		w.p.ctl.ServeConn(context.Background(), pipeConn{server}, control.Peer{UID: uid, PID: os.Getpid()})
	}()
	raw, err := json.Marshal(req)
	require.NoError(t, err)
	_, err = client.Write(append(raw, '\n'))
	require.NoError(t, err)
	r := bufio.NewReader(client)
	line, err := r.ReadBytes('\n')
	require.NoError(t, err)
	var resp control.Response
	require.NoError(t, json.Unmarshal(line, &resp))
	return resp, client, r
}

func sessionEnv(resp control.Response) map[string]string {
	env := map[string]string{}
	for _, e := range resp.Session.Env.Set {
		env[e.Name] = e.Value
	}
	return env
}

// selfSigned returns a certificate for host that is its own CA, and a pool
// trusting it.
func selfSigned(t *testing.T, host string) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: host}, DNSNames: []string{host},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign, BasicConstraintsValid: true, IsCA: true,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	require.NoError(t, err)
	leaf, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	pool := x509.NewCertPool()
	pool.AddCert(leaf)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, pool
}

// stripeUpstream stands a TLS server in for api.stripe.com and reports the
// Authorization header it receives.
func stripeUpstream(t *testing.T) (placeholder.Upstream, <-chan string) {
	t.Helper()
	cert, pool := selfSigned(t, "api.stripe.com")
	seen := make(chan string, 8)
	up := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen <- r.Header.Get("Authorization")
		_, _ = io.WriteString(w, "balance-ok")
	}))
	up.TLS = &tls.Config{Certificates: []tls.Certificate{cert}}
	up.StartTLS()
	t.Cleanup(up.Close)
	return placeholder.Upstream{Roots: pool, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, network, up.Listener.Addr().String())
	}}, seen
}

func TestPartitionServesPlaceholderWithoutTheRealValue(t *testing.T) {
	upstream, seen := stripeUpstream(t)
	w := newSessWorld(t, func(s *Server) { s.upstream = upstream })
	w.seed(t, "stripe", "secret_key", realStripeKey)
	w.allowHost(t, "stripe")

	resp, _, _ := w.call(t, control.Request{Op: control.OpRunSession, Run: &control.RunRequest{Connection: "stripe", Command: []string{"true"}}})
	require.True(t, resp.OK, resp.Error)
	require.Equal(t, "placeholder", resp.Session.Runtime, "a bound template selects placeholder by default")
	raw, _ := json.Marshal(resp)
	assert.NotContains(t, string(raw), realStripeKey, "the response carries placeholders only")
	assert.Contains(t, sessionEnv(resp)["STRIPE_SECRET_KEY"], "klph_")
	assert.Contains(t, resp.Session.CAPEM, "BEGIN CERTIFICATE", "the child trusts the session CA")
	assert.NotContains(t, resp.Session.CAPEM, "PRIVATE KEY", "the CA key stays in the broker")

	// The proxy in the broker swaps the placeholder for the stored value.
	ok, conn, r := w.call(t, control.Request{Op: control.OpProxy, Proxy: resp.Session.ProxyID, RunID: resp.Session.RunID})
	require.True(t, ok.OK, ok.Error)
	_, err := io.WriteString(conn, "CONNECT api.stripe.com:443 HTTP/1.1\r\nHost: api.stripe.com:443\r\n\r\n")
	require.NoError(t, err)
	status, err := r.ReadString('\n')
	require.NoError(t, err)
	require.Contains(t, status, "200")
	for {
		line, err := r.ReadString('\n')
		require.NoError(t, err)
		if line == "\r\n" {
			break
		}
	}
	roots := x509.NewCertPool()
	require.True(t, roots.AppendCertsFromPEM([]byte(resp.Session.CAPEM)))
	tc := tls.Client(&bufConn{Conn: conn, r: r}, &tls.Config{ServerName: "api.stripe.com", RootCAs: roots})
	require.NoError(t, tc.Handshake())
	_, err = io.WriteString(tc, "GET /v1/balance HTTP/1.1\r\nHost: api.stripe.com\r\nAuthorization: Bearer "+sessionEnv(resp)["STRIPE_SECRET_KEY"]+"\r\nConnection: close\r\n\r\n")
	require.NoError(t, err)
	body, _ := io.ReadAll(tc)
	assert.Contains(t, string(body), "balance-ok")
	select {
	case got := <-seen:
		assert.Equal(t, "Bearer "+realStripeKey, got)
	case <-time.After(5 * time.Second):
		t.Fatal("the upstream never saw the request")
	}
}

type bufConn struct {
	net.Conn
	r *bufio.Reader
}

func (c *bufConn) Read(p []byte) (int, error) { return c.r.Read(p) }

func TestTwoPlaceholderRunsAreIndependentSessions(t *testing.T) {
	w := newSessWorld(t, nil)
	w.seed(t, "stripe", "secret_key", realStripeKey)
	w.allowHost(t, "stripe")
	open := func() control.Response {
		resp, _, _ := w.call(t, control.Request{Op: control.OpRunSession, Run: &control.RunRequest{Connection: "stripe", Command: []string{"true"}}})
		require.True(t, resp.OK, resp.Error)
		return resp
	}
	a, b := open(), open()
	for _, r := range []control.Response{a, b} {
		assert.Equal(t, "http://"+runner.GatewayAddrPlaceholder, sessionEnv(r)["HTTPS_PROXY"], "the address is the client's own per-run listener, never a fixed port")
	}
	assert.NotEqual(t, a.Session.ProxyID, b.Session.ProxyID, "each run has its own proxy, so the client listens on its own ephemeral port")
	assert.NotEqual(t, a.Session.RunID, b.Session.RunID)
	assert.NotEqual(t, a.Session.CAPEM, b.Session.CAPEM, "each run has its own CA")
	assert.NotEqual(t, sessionEnv(a)["STRIPE_SECRET_KEY"], sessionEnv(b)["STRIPE_SECRET_KEY"])
	for _, r := range []control.Response{a, b} {
		end, _, _ := w.call(t, control.Request{Op: control.OpEndSession, Proxy: r.Session.ProxyID})
		assert.True(t, end.OK)
	}
}

// pgLogin is what the fake database saw from the adapter.
type pgLogin struct{ user, database, password string }

// fakePostgres serves one connection over the wire protocol: SSLRequest, TLS,
// startup, a cleartext password request and the password's check against want.
// It reports the login it saw and answers AuthenticationOk and ReadyForQuery
// only when the password equals want.
func fakePostgres(t *testing.T, cert tls.Certificate, want string, logins chan<- pgLogin) func(context.Context, string, string) (net.Conn, error) {
	t.Helper()
	readPacket := func(c net.Conn) ([]byte, error) {
		var head [4]byte
		if _, err := io.ReadFull(c, head[:]); err != nil {
			return nil, err
		}
		body := make([]byte, binary.BigEndian.Uint32(head[:])-4)
		_, err := io.ReadFull(c, body)
		return body, err
	}
	return func(context.Context, string, string) (net.Conn, error) {
		near, far := net.Pipe()
		go func() {
			defer func() { _ = far.Close() }()
			ssl, err := readPacket(far)
			if err != nil || binary.BigEndian.Uint32(ssl) != 80877103 {
				return
			}
			if _, err := far.Write([]byte{'S'}); err != nil {
				return
			}
			conn := tls.Server(far, &tls.Config{Certificates: []tls.Certificate{cert}})
			start, err := readPacket(conn)
			if err != nil || len(start) < 4 {
				return
			}
			params := strings.Split(string(start[4:]), "\x00")
			login := pgLogin{}
			for i := 0; i+1 < len(params); i += 2 {
				switch params[i] {
				case "user":
					login.user = params[i+1]
				case "database":
					login.database = params[i+1]
				}
			}
			if _, err := conn.Write([]byte{'R', 0, 0, 0, 8, 0, 0, 0, 3}); err != nil {
				return
			}
			var head [5]byte
			if _, err := io.ReadFull(conn, head[:]); err != nil || head[0] != 'p' {
				return
			}
			pw := make([]byte, binary.BigEndian.Uint32(head[1:])-4)
			if _, err := io.ReadFull(conn, pw); err != nil {
				return
			}
			login.password = strings.TrimSuffix(string(pw), "\x00")
			logins <- login
			if login.password != want {
				body := []byte("SFATAL\x00C28P01\x00Mpassword authentication failed\x00\x00")
				_, _ = conn.Write(append(binary.BigEndian.AppendUint32([]byte{'E'}, uint32(4+len(body))), body...))
				return
			}
			_, _ = conn.Write([]byte{'R', 0, 0, 0, 8, 0, 0, 0, 0, 'Z', 0, 0, 0, 5, 'I'})
			_, _ = io.Copy(io.Discard, conn)
		}()
		return near, nil
	}
}

func TestPartitionServesAdapter(t *testing.T) {
	cert, pool := selfSigned(t, "db.abc.supabase.co")
	logins := make(chan pgLogin, 2)
	w := newSessWorld(t, func(s *Server) {
		s.dbTLS = &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}
		s.upstream = placeholder.Upstream{Dial: fakePostgres(t, cert, realDBSecret, logins)}
	})
	w.seed(t, "supabase", "db_password", realDBSecret)
	w.allowHost(t, "supabase")

	resp, _, _ := w.call(t, control.Request{Op: control.OpRunSession, Run: &control.RunRequest{
		Connection: "supabase", Runtime: "adapter", Target: "db.abc.supabase.co:5432", DBUser: "app_owner", Database: "prod", Command: []string{"psql"},
	}})
	require.True(t, resp.OK, resp.Error)
	assert.Equal(t, "adapter", resp.Session.Runtime)
	raw, _ := json.Marshal(resp)
	assert.NotContains(t, string(raw), realDBSecret)
	token := sessionEnv(resp)["PGPASSWORD"]
	assert.True(t, strings.HasPrefix(token, "klph_"), "the child's password is the session token")

	ok, conn, r := w.call(t, control.Request{Op: control.OpProxy, Proxy: resp.Session.ProxyID, RunID: resp.Session.RunID})
	require.True(t, ok.OK, ok.Error)
	startup := []byte("user\x00whoever\x00database\x00\x00\x00")
	pkt := make([]byte, 8, 8+len(startup))
	binary.BigEndian.PutUint32(pkt, uint32(8+len(startup)))
	binary.BigEndian.PutUint32(pkt[4:], 196608)
	_, err := conn.Write(append(pkt, startup...))
	require.NoError(t, err)
	head := make([]byte, 9)
	_, err = io.ReadFull(r, head)
	require.NoError(t, err)
	assert.Equal(t, byte('R'), head[0])
	pw := append([]byte(token), 0)
	_, err = conn.Write(append([]byte{'p', 0, 0, 0, byte(4 + len(pw))}, pw...))
	require.NoError(t, err)

	select {
	case got := <-logins:
		assert.Equal(t, "app_owner", got.user)
		assert.Equal(t, "prod", got.database)
		assert.Equal(t, realDBSecret, got.password, "the adapter authenticates upstream with the stored password, not the token")
	case <-time.After(5 * time.Second):
		t.Fatal("the database never saw a login")
	}
	// The database accepted the login, so the client sees it become ready.
	require.NoError(t, conn.SetReadDeadline(time.Now().Add(5*time.Second)))
	for {
		var h [5]byte
		_, err := io.ReadFull(r, h[:])
		require.NoError(t, err, "the client never saw ReadyForQuery")
		body := make([]byte, binary.BigEndian.Uint32(h[1:])-4)
		_, err = io.ReadFull(r, body)
		require.NoError(t, err)
		require.NotEqual(t, byte('E'), h[0], "the database refused the login: %q", body)
		if h[0] == 'Z' {
			break
		}
	}
}

func TestSessionIDOfOnePartitionIsUnknownToAnother(t *testing.T) {
	w := newSessWorld(t, nil)
	w.seed(t, "stripe", "secret_key", realStripeKey)
	w.allowHost(t, "stripe")
	other, err := w.srv.partition(context.Background(), sessUID+1)
	require.NoError(t, err)
	b := &sessWorld{srv: w.srv, p: other, log: w.log}
	b.allowHost(t, "stripe")

	resp, _, _ := w.call(t, control.Request{Op: control.OpRunSession, Run: &control.RunRequest{Connection: "stripe", Command: []string{"true"}}})
	require.True(t, resp.OK, resp.Error)
	// Another user's partition has its own managers: the id means nothing there.
	got, _, _ := b.callAs(t, sessUID+1, control.Request{Op: control.OpProxy, Proxy: resp.Session.ProxyID})
	assert.Equal(t, control.CodeNotFound, got.Code)
	assert.Contains(t, got.Error, "no such placeholder session")
	// Ending it through the other partition leaves it open in its own.
	end, _, _ := b.callAs(t, sessUID+1, control.Request{Op: control.OpEndSession, Proxy: resp.Session.ProxyID})
	assert.True(t, end.OK)
	_, open := w.p.sessions.placeholders.Get(resp.Session.ProxyID)
	assert.True(t, open, "the other partition could not end the session")
}

func TestPartitionsAreIsolated(t *testing.T) {
	w := newSessWorld(t, nil)
	w.seed(t, "stripe", "secret_key", realStripeKey)
	other, err := w.srv.partition(context.Background(), sessUID+1)
	require.NoError(t, err)
	require.NotSame(t, w.p.sessions.placeholders, other.sessions.placeholders)
	require.NotSame(t, w.p.sessions.adapters, other.sessions.adapters)

	got, err := storeResolver{store: w.p.store}.Resolve(context.Background(), "stripe", "secret_key")
	require.NoError(t, err)
	assert.Equal(t, realStripeKey, string(got))
	_, err = storeResolver{store: other.store}.Resolve(context.Background(), "stripe", "secret_key")
	assert.Error(t, err, "another user's partition does not see the value")
}

// TestPartitionIgnoresTheCallersUpstreamProxy shows the broker does not dial a
// proxy address a client reports: a listener named as UpstreamProxy gets no
// connection while the session's request is made.
func TestPartitionIgnoresTheCallersUpstreamProxy(t *testing.T) {
	// The upstream name resolves to loopback, which the guarded dial refuses, so
	// the only way to a connection is through the reported proxy.
	w := newSessWorld(t, func(s *Server) {
		s.upstream = placeholder.Upstream{Lookup: func(context.Context, string) ([]net.IP, error) {
			return []net.IP{net.ParseIP("127.0.0.1")}, nil
		}}
	})
	w.seed(t, "stripe", "secret_key", realStripeKey)
	w.allowHost(t, "stripe")

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = ln.Close() })
	accepted := make(chan struct{}, 4)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			accepted <- struct{}{}
			_ = c.Close()
		}
	}()

	resp, _, _ := w.call(t, control.Request{Op: control.OpRunSession, Run: &control.RunRequest{
		Connection: "stripe", Command: []string{"true"}, UpstreamProxy: "http://" + ln.Addr().String(),
	}})
	require.True(t, resp.OK, resp.Error)
	ok, conn, r := w.call(t, control.Request{Op: control.OpProxy, Proxy: resp.Session.ProxyID, RunID: resp.Session.RunID})
	require.True(t, ok.OK, ok.Error)
	_, err = io.WriteString(conn, "CONNECT api.stripe.com:443 HTTP/1.1\r\nHost: api.stripe.com:443\r\n\r\n")
	require.NoError(t, err)
	for {
		line, err := r.ReadString('\n')
		require.NoError(t, err)
		if line == "\r\n" {
			break
		}
	}
	roots := x509.NewCertPool()
	require.True(t, roots.AppendCertsFromPEM([]byte(resp.Session.CAPEM)))
	tc := tls.Client(&bufConn{Conn: conn, r: r}, &tls.Config{ServerName: "api.stripe.com", RootCAs: roots})
	require.NoError(t, tc.Handshake())
	_, err = io.WriteString(tc, "GET /v1/balance HTTP/1.1\r\nHost: api.stripe.com\r\nAuthorization: Bearer "+sessionEnv(resp)["STRIPE_SECRET_KEY"]+"\r\nConnection: close\r\n\r\n")
	require.NoError(t, err)
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	answer, _ := io.ReadAll(tc)
	assert.NotContains(t, string(answer), "200 OK", "the request must not reach a provider through the guard")

	select {
	case <-accepted:
		t.Fatal("the broker connected to the proxy address the client reported")
	case <-time.After(500 * time.Millisecond):
	}
}

// TestHostRunIsRefusedUntilPolicyAllowIsApplied walks the path a user takes: the
// default policy refuses a host caller and names the command that fixes it, and
// the document that command writes lets the run through.
func TestHostRunIsRefusedUntilPolicyAllowIsApplied(t *testing.T) {
	w := newSessWorld(t, nil)
	w.seed(t, "stripe", "secret_key", realStripeKey)
	fallback := []byte(`{"schema_version":2,"connection":"*","default":"deny","callers":{"human":{"allow":true},"agent":"deny","host":"deny","service":"deny"}}`)
	require.NoError(t, w.p.policy.Accept(map[string][]byte{"policy.json": defaultRules(t), "policy.d/_default.json": fallback}, "test"))
	run := control.Request{Op: control.OpRunSession, Run: &control.RunRequest{Connection: "stripe", Command: []string{"true"}}}

	resp, _, _ := w.call(t, run)
	require.False(t, resp.OK)
	assert.Contains(t, resp.Error, "keylatch policy allow stripe --as host --runtime placeholder")

	// The document `keylatch policy allow stripe --as host --runtime placeholder` writes.
	doc, err := connpolicy.Marshal(connpolicy.Document{
		SchemaVersion: connpolicy.SchemaVersion, Connection: "stripe", Default: "deny",
		Callers: map[callerkind.Kind]connpolicy.CallerRule{callerkind.Host: {Allow: true, Runtimes: []string{"placeholder"}}},
	})
	require.NoError(t, err)
	require.NoError(t, w.p.policy.Accept(map[string][]byte{"policy.json": defaultRules(t), "policy.d/_default.json": fallback, "policy.d/stripe.json": doc}, "test"))
	resp, _, _ = w.call(t, run)
	require.True(t, resp.OK, resp.Error)
	assert.Equal(t, "placeholder", resp.Session.Runtime)
}
