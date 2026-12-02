package proxy

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// fakeGHES is a TLS server whose certificate is valid for ghe.example.com
// only, standing in for an Enterprise Server on a private network.
type fakeGHES struct {
	srv   *httptest.Server
	roots *x509.CertPool
	mu    sync.Mutex
	auth  []string
}

func newFakeGHES(t *testing.T) *fakeGHES {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "ghe.example.com"}, DNSNames: []string{"ghe.example.com"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	require.NoError(t, err)
	cert, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	f := &fakeGHES{roots: x509.NewCertPool()}
	f.roots.AddCert(cert)
	f.srv = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		f.auth = append(f.auth, r.Header.Get("Authorization"))
		f.mu.Unlock()
		_, _ = io.WriteString(w, "ok")
	}))
	f.srv.TLS = &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}, MinVersion: tls.VersionTLS12}
	f.srv.StartTLS()
	t.Cleanup(f.srv.Close)
	return f
}

// get sends one request through a listener built the way the gateway builds
// it, with the egress guard live: the name resolves to 10.1.2.3 and the
// vetted address is dialed at the fake. It returns the status, the body and
// the addresses the guard let through to the dial.
func getThroughListener(t *testing.T, ghes *fakeGHES, privateHosts []string) (int, string, []string) {
	t.Helper()
	inj, err := NewGitHubInjector("ghe.example.com", []string{"acme/widgets"}, func(context.Context) (string, time.Time, error) {
		return "ghs_private", time.Now().Add(time.Hour), nil
	})
	require.NoError(t, err)
	set, err := NewGitHubSet(inj)
	require.NoError(t, err)
	dir := t.TempDir()
	ca, err := LoadOrCreateFileCA(filepath.Join(dir, "c.pem"), filepath.Join(dir, "c.key"), []string{"ghe.example.com"})
	require.NoError(t, err)
	srv := &Server{Token: "tok", GitHub: set, CA: ca, PrivateHosts: privateHosts}

	var mu sync.Mutex
	var dialed []string
	g := srv.guard()
	g.Lookup = func(context.Context, string) ([]net.IP, error) { return []net.IP{net.ParseIP("10.1.2.3")}, nil }
	g.Roots = ghes.roots
	g.DialVetted = func(ctx context.Context, network, addr string) (net.Conn, error) {
		mu.Lock()
		dialed = append(dialed, addr)
		mu.Unlock()
		return (&net.Dialer{}).DialContext(ctx, network, ghes.srv.Listener.Addr().String())
	}
	srv.UpstreamTransport = g.Transport()

	front := httptest.NewServer(srv)
	t.Cleanup(front.Close)
	pool := x509.NewCertPool()
	require.True(t, pool.AppendCertsFromPEM(ca.CertPEM()))
	pu, _ := url.Parse(front.URL)
	tr := &http.Transport{Proxy: http.ProxyURL(pu), ProxyConnectHeader: http.Header{"Proxy-Authorization": {"Bearer tok"}}, TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}}
	t.Cleanup(tr.CloseIdleConnections)
	resp, err := (&http.Client{Transport: tr}).Get("https://ghe.example.com/api/v3/repos/acme/widgets")
	require.NoError(t, err)
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	mu.Lock()
	defer mu.Unlock()
	return resp.StatusCode, string(b), append([]string(nil), dialed...)
}

func TestPrivateHost_NamedHostOnAPrivateAddressIsServedWithTheToken(t *testing.T) {
	ghes := newFakeGHES(t)
	status, body, dialed := getThroughListener(t, ghes, []string{"ghe.example.com"})
	assert.Equal(t, http.StatusOK, status)
	assert.Equal(t, "ok", body)
	assert.Equal(t, []string{"10.1.2.3:443"}, dialed, "the vetted address is the one dialed")
	ghes.mu.Lock()
	defer ghes.mu.Unlock()
	assert.Equal(t, []string{"Bearer ghs_private"}, ghes.auth)
}

func TestPrivateHost_WithoutTheNameTheAddressIsRefused(t *testing.T) {
	for name, hosts := range map[string][]string{
		"no host named":      nil,
		"another host named": {"other.example.com"},
		"a wildcard":         {"*.example.com"},
	} {
		t.Run(name, func(t *testing.T) {
			ghes := newFakeGHES(t)
			status, body, dialed := getThroughListener(t, ghes, hosts)
			assert.Equal(t, http.StatusForbidden, status)
			assert.JSONEq(t, `{"error":"destination_refused"}`, body)
			assert.Empty(t, dialed, "nothing was dialed")
			assert.Empty(t, ghes.auth, "the token never left")
		})
	}
}
