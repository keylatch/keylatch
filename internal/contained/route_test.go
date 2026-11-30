package contained

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keylatch/keylatch/internal/audit"
	"github.com/keylatch/keylatch/internal/canary"
	"github.com/keylatch/keylatch/internal/egress"
	"github.com/keylatch/keylatch/internal/placeholder"
	"github.com/keylatch/keylatch/internal/registry"
)

func TestConnectTarget(t *testing.T) {
	got, ok := connectTarget("CONNECT api.stripe.com:443 HTTP/1.1\r\n")
	assert.True(t, ok)
	assert.Equal(t, "api.stripe.com:443", got)
	for _, line := range []string{"GET http://api.stripe.com/ HTTP/1.1", "CONNECT", "", "connect a:1 HTTP/1.1"} {
		_, ok := connectTarget(line)
		assert.False(t, ok, line)
	}
}

type staticResolver struct{}

func (staticResolver) Resolve(context.Context, string, string) ([]byte, error) {
	return []byte("real-value"), nil
}

type publicName struct{}

func (publicName) LookupNetIP(context.Context, string, string) ([]netip.Addr, error) {
	return []netip.Addr{netip.MustParseAddr("93.184.216.34")}, nil
}

type routerFixture struct {
	router   Router
	session  *placeholder.Session
	decoy    string
	tripped  atomic.Int32
	denied   atomic.Int32
	upstream atomic.Int32
}

func newRouterFixture(t *testing.T) *routerFixture {
	t.Helper()
	f := &routerFixture{}
	tmpl := registry.CustomBinding{
		Hosts: []string{"api.billing.example:443"},
		Slots: []registry.Slot{{Field: "token", In: registry.SlotHeader, Name: "Authorization", Scheme: "Bearer", Hosts: []string{"api.billing.example:443"}}},
		Shape: registry.PlaceholderShape{Prefix: "bl_", MinLength: 32},
		Env:   map[string]string{"token": "BILLING_API_KEY"},
	}.Template("billing", []string{"token"})
	mgr, err := placeholder.NewManager(placeholder.Config{Resolver: staticResolver{}, Audit: audit.Discard{}})
	require.NoError(t, err)
	t.Cleanup(mgr.Close)
	decoys, err := canary.NewSet("billing")
	require.NoError(t, err)
	f.decoy = decoys.Values[0]
	f.session, err = mgr.Open(placeholder.OpenRequest{Template: tmpl, Decoys: &decoys, OnCanary: func(string, string) { f.tripped.Add(1) }})
	require.NoError(t, err)
	proxy := &egress.Proxy{
		Policy:   egress.Policy{Allow: []string{"api.billing.example"}},
		Resolver: publicName{},
		Dial: func(context.Context, string, string) (net.Conn, error) {
			f.upstream.Add(1)
			return nil, fmt.Errorf("no network in this test")
		},
		OnDeny: func(string, string) { f.denied.Add(1) },
	}
	f.router = Router{Proxy: proxy, Session: f.session}
	return f
}

// serve runs the router on one end of a pipe and returns the child's end.
func (f *routerFixture) serve(t *testing.T) net.Conn {
	t.Helper()
	child, server := net.Pipe()
	t.Cleanup(func() { _ = child.Close() })
	go f.router.ServeConn(server)
	_ = child.SetDeadline(time.Now().Add(10 * time.Second))
	return child
}

func TestRouterSendsACanaryOnABoundConnectionToTheSession(t *testing.T) {
	f := newRouterFixture(t)
	child := f.serve(t)
	_, err := fmt.Fprint(child, "CONNECT api.billing.example:443 HTTP/1.1\r\nHost: api.billing.example:443\r\n\r\n")
	require.NoError(t, err)
	br := bufio.NewReader(child)
	status, err := br.ReadString('\n')
	require.NoError(t, err)
	require.Contains(t, status, "200")
	_, err = br.ReadString('\n')
	require.NoError(t, err)

	roots := x509.NewCertPool()
	require.True(t, roots.AppendCertsFromPEM(f.session.CAPEM()))
	tc := tls.Client(&bufferedClient{Conn: child, r: br}, &tls.Config{RootCAs: roots, ServerName: "api.billing.example", MinVersion: tls.VersionTLS12})
	require.NoError(t, tc.Handshake())
	_, err = fmt.Fprintf(tc, "GET /v1 HTTP/1.1\r\nHost: api.billing.example\r\nAuthorization: Bearer %s\r\n\r\n", f.decoy)
	require.NoError(t, err)
	reply, _ := bufio.NewReader(tc).ReadString('\n')
	assert.Contains(t, reply, "403")
	assert.True(t, f.session.Suspended())
	// The refusal is sent before the run is told, so the notice can follow the reply.
	assert.Eventually(t, func() bool { return f.tripped.Load() == 1 }, 5*time.Second, 5*time.Millisecond, "the run is told about the decoy")
	assert.Zero(t, f.upstream.Load(), "nothing is forwarded")
}

type bufferedClient struct {
	net.Conn
	r *bufio.Reader
}

func (c *bufferedClient) Read(p []byte) (int, error) { return c.r.Read(p) }

func TestRouterRefusesABoundHostOnAnUnboundPort(t *testing.T) {
	f := newRouterFixture(t)
	child := f.serve(t)
	_, err := fmt.Fprint(child, "CONNECT api.billing.example:8443 HTTP/1.1\r\nHost: api.billing.example:8443\r\n\r\n")
	require.NoError(t, err)
	status, _ := bufio.NewReader(child).ReadString('\n')
	assert.True(t, strings.Contains(status, "403"), status)
	assert.EqualValues(t, 1, f.denied.Load(), "the egress proxy refused it")
	assert.Zero(t, f.upstream.Load())
	assert.False(t, f.session.Suspended(), "the session never saw the connection")
}
