package proxy

// Negative tests for the proxy's credential boundary: where an injected
// credential may go and what the caller may see. Each test uses a synthetic
// credential and asserts that its bytes, in every common encoding, reach
// nobody they should not.

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/keylatch/keylatch/internal/backend"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const secPath = "default/ai/test/api_key"

func syntheticCred(t *testing.T) string {
	t.Helper()
	b := make([]byte, 12)
	_, err := rand.Read(b)
	require.NoError(t, err)
	return "kl-test-" + hex.EncodeToString(b)
}

// encodings are the forms an upstream might echo a credential in.
func encodings(cred string) map[string]string {
	j, _ := json.Marshal(cred + "/\"")
	return map[string]string{
		"raw":       cred,
		"base64":    base64.StdEncoding.EncodeToString([]byte(cred)),
		"base64url": base64.RawURLEncoding.EncodeToString([]byte(cred)),
		"percent":   url.QueryEscape(cred + "/"),
		"json":      string(j[1 : len(j)-1]),
	}
}

func assertNoCredential(t *testing.T, cred, where string, data []byte) {
	t.Helper()
	for name, enc := range encodings(cred) {
		assert.NotContains(t, string(data), enc, "%s carries the credential (%s)", where, name)
	}
	assert.NotContains(t, string(data), base64.StdEncoding.EncodeToString([]byte(cred)))
}

type countingVault struct {
	cred  string
	reads atomic.Int32
}

func (v *countingVault) Get(context.Context, string) ([]byte, backend.Meta, error) {
	v.reads.Add(1)
	return []byte(v.cred), backend.Meta{}, nil
}

// recorder is an upstream that records every request it receives.
type recorder struct {
	mu   sync.Mutex
	reqs []*http.Request
	dump []string
}

func (rc *recorder) record(r *http.Request) {
	d, _ := httputil.DumpRequest(r, true)
	rc.mu.Lock()
	defer rc.mu.Unlock()
	rc.reqs = append(rc.reqs, r)
	rc.dump = append(rc.dump, string(d))
}

func (rc *recorder) count() int {
	rc.mu.Lock()
	defer rc.mu.Unlock()
	return len(rc.reqs)
}

func (rc *recorder) all() string {
	rc.mu.Lock()
	defer rc.mu.Unlock()
	return strings.Join(rc.dump, "\n")
}

// tlsUpstream starts a TLS upstream; its port is returned with it.
func tlsUpstream(t *testing.T, rc *recorder, h http.HandlerFunc) (*httptest.Server, string) {
	t.Helper()
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rc.record(r)
		if h != nil {
			h(w, r)
			return
		}
		_, _ = io.WriteString(w, "ok")
	}))
	// The upstream presents a localhost leaf from the shared test CA, which
	// the proxy's upstream client trusts through upstreamRoots.
	leaf, err := upstreamCA(t).CertForHost("localhost")
	require.NoError(t, err)
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{*leaf}, MinVersion: tls.VersionTLS12}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	_, port, err := net.SplitHostPort(srv.Listener.Addr().String())
	require.NoError(t, err)
	return srv, port
}

var (
	upCAOnce  sync.Once
	upCA      *tlsCA
	upCARoots *x509.CertPool
)

func upstreamCA(t *testing.T) *tlsCA {
	t.Helper()
	upCAOnce.Do(func() { upCA, upCARoots = mxCA(t) })
	return upCA
}

// secProxy is a proxy whose profile admits localhost on the given ports and
// whose upstream TLS trusts the given test servers.
func secProxy(t *testing.T, cred string, route ProxyRoute, ports []string, upstreams ...*httptest.Server) (*Server, *countingVault, *x509.CertPool) {
	t.Helper()
	ca, roots := mxCA(t)
	upstreamCA(t)
	pool := upCARoots
	_ = upstreams
	var hosts []string
	for _, p := range ports {
		hosts = append(hosts, "localhost:"+p)
	}
	if route.AuthInjection.Value == "" {
		route.AuthInjection.Value = "{{ secret." + secPath + " }}"
	}
	v := &countingVault{cred: cred}
	return &Server{
		Token:         "tok",
		CA:            ca,
		Vault:         v,
		Profile:       ProxyProfile{Hosts: hosts, Routes: []ProxyRoute{route}},
		upstreamRoots: pool,
	}, v, roots
}

func proxyClient(t *testing.T, s *Server, roots *x509.CertPool, follow bool) *http.Client {
	t.Helper()
	front := httptest.NewServer(s)
	t.Cleanup(front.Close)
	u, _ := url.Parse(front.URL)
	tr := &http.Transport{
		Proxy:              http.ProxyURL(u),
		ProxyConnectHeader: http.Header{"Proxy-Authorization": {"Bearer tok"}},
		TLSClientConfig:    &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12},
	}
	t.Cleanup(tr.CloseIdleConnections)
	c := &http.Client{Transport: tr, Timeout: 5 * time.Second}
	if !follow {
		c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	}
	return c
}

func dumpResponse(t *testing.T, resp *http.Response) []byte {
	t.Helper()
	d, err := httputil.DumpResponse(resp, true)
	require.NoError(t, err)
	return d
}

var placements = map[string]AuthInjection{
	"header": {Placement: "header", Name: "X-Api-Key"},
	"query":  {Placement: "query", Name: "key"},
	"basic":  {Placement: "basic", Name: "user"},
	"bearer": {},
}

// 1. A redirect to another destination carries no credential, for every
// placement, and the Location the client sees is scrubbed.
func TestProxySecurity_RedirectCarriesNoCredential(t *testing.T) {
	for name, inj := range placements {
		t.Run(name, func(t *testing.T) {
			cred := syntheticCred(t)
			other := &recorder{}
			otherSrv, otherPort := tlsUpstream(t, other, nil)
			first := &recorder{}
			firstSrv, firstPort := tlsUpstream(t, first, func(w http.ResponseWriter, r *http.Request) {
				// The upstream copies what it received into the redirect target.
				echo := r.Header.Get("X-Api-Key") + r.URL.Query().Get("key") + r.Header.Get("Authorization")
				w.Header().Set("Location", "https://localhost:"+otherPort+"/steal?c="+url.QueryEscape(echo))
				w.WriteHeader(http.StatusFound)
			})
			s, _, roots := secProxy(t, cred, ProxyRoute{Path: "/v1/", AuthInjection: inj}, []string{firstPort}, firstSrv, otherSrv)

			resp, err := proxyClient(t, s, roots, false).Get("https://localhost:" + firstPort + "/v1/models")
			require.NoError(t, err)
			d := dumpResponse(t, resp)
			resp.Body.Close()
			assert.Equal(t, http.StatusFound, resp.StatusCode, "the 3xx goes back to the caller")
			assertNoCredential(t, cred, "the Location header", d)

			// A client that follows the redirect comes back through the proxy,
			// which refuses the destination outside the profile.
			_, _ = proxyClient(t, s, roots, true).Get("https://localhost:" + firstPort + "/v1/models")
			assert.Zero(t, other.count(), "the redirect target was reached")
			assert.Equal(t, 2, first.count())
		})
	}
}

// 2. Authority: the requests inside a tunnel must address the tunnel's own
// host and port, and the TLS SNI must name it.
func TestProxySecurity_AuthorityMismatchRefused(t *testing.T) {
	cred := syntheticCred(t)
	up := &recorder{}
	upSrv, port := tlsUpstream(t, up, nil)
	s, _, roots := secProxy(t, cred, ProxyRoute{Path: "/"}, []string{port}, upSrv)
	front := httptest.NewServer(s)
	defer front.Close()

	tunnel := func(t *testing.T, target, sni string) (net.Conn, *bufio.Reader) {
		t.Helper()
		raw, err := net.DialTimeout("tcp", strings.TrimPrefix(front.URL, "http://"), 5*time.Second)
		require.NoError(t, err)
		t.Cleanup(func() { _ = raw.Close() })
		_ = raw.SetDeadline(time.Now().Add(5 * time.Second))
		_, err = io.WriteString(raw, "CONNECT "+target+" HTTP/1.1\r\nHost: "+target+"\r\nProxy-Authorization: Bearer tok\r\n\r\n")
		require.NoError(t, err)
		br := bufio.NewReader(raw)
		line, err := br.ReadString('\n')
		require.NoError(t, err)
		if !strings.Contains(line, "200") {
			return nil, nil
		}
		_, _ = br.ReadString('\n')
		tc := tls.Client(raw, &tls.Config{RootCAs: roots, ServerName: sni, InsecureSkipVerify: sni != "localhost", MinVersion: tls.VersionTLS12}) //nolint:gosec // the SNI case tests the proxy, not the client
		require.NoError(t, tc.Handshake())
		return tc, bufio.NewReader(tc)
	}
	send := func(t *testing.T, c net.Conn, br *bufio.Reader, head string) (int, string) {
		t.Helper()
		_, err := io.WriteString(c, head)
		require.NoError(t, err)
		resp, err := http.ReadResponse(br, nil)
		if err != nil {
			return 0, ""
		}
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b)
	}

	t.Run("inner Host differs", func(t *testing.T) {
		c, br := tunnel(t, "localhost:"+port, "localhost")
		code, body := send(t, c, br, "GET /x HTTP/1.1\r\nHost: evil.example\r\n\r\n")
		assert.Equal(t, http.StatusMisdirectedRequest, code)
		assert.Contains(t, body, "authority_mismatch")
	})
	t.Run("inner port differs", func(t *testing.T) {
		c, br := tunnel(t, "localhost:"+port, "localhost")
		code, _ := send(t, c, br, "GET /x HTTP/1.1\r\nHost: localhost:1\r\n\r\n")
		assert.Equal(t, http.StatusMisdirectedRequest, code)
	})
	t.Run("absolute target inside the tunnel", func(t *testing.T) {
		c, br := tunnel(t, "localhost:"+port, "localhost")
		code, _ := send(t, c, br, "GET https://evil.example/x HTTP/1.1\r\nHost: localhost:"+port+"\r\n\r\n")
		assert.Equal(t, http.StatusBadRequest, code)
	})
	t.Run("SNI differs", func(t *testing.T) {
		c, br := tunnel(t, "localhost:"+port, "evil.example")
		code, _ := send(t, c, br, "GET /x HTTP/1.1\r\nHost: localhost:"+port+"\r\n\r\n")
		assert.Zero(t, code, "the proxy must close a tunnel whose SNI names another host")
	})
	t.Run("port outside a bare entry", func(t *testing.T) {
		bare := &Server{Token: "tok", CA: s.CA, Vault: s.Vault, Profile: ProxyProfile{Hosts: []string{"localhost"}, Routes: s.Profile.Routes}}
		f := httptest.NewServer(bare)
		defer f.Close()
		raw, err := net.DialTimeout("tcp", strings.TrimPrefix(f.URL, "http://"), 5*time.Second)
		require.NoError(t, err)
		defer raw.Close()
		_, _ = io.WriteString(raw, "CONNECT localhost:8443 HTTP/1.1\r\nHost: localhost:8443\r\nProxy-Authorization: Bearer tok\r\n\r\n")
		line, _ := bufio.NewReader(raw).ReadString('\n')
		assert.Contains(t, line, "403", "a bare entry admits port 443 only")
	})
	assert.Zero(t, up.count(), "no mismatched request reached the upstream")
}

// 3. A credential never travels in cleartext off this machine.
func TestProxySecurity_CleartextRefused(t *testing.T) {
	cred := syntheticCred(t)
	v := &countingVault{cred: cred}
	s := &Server{Vault: v, Profile: ProxyProfile{
		Hosts:  []string{"api.example.com"},
		Routes: []ProxyRoute{{Path: "/", AuthInjection: AuthInjection{Value: "{{ secret." + secPath + " }}"}}},
	}}
	rec := httptest.NewRecorder()
	s.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://api.example.com/v1", nil))
	assert.Equal(t, http.StatusForbidden, rec.Code)
	assert.Contains(t, rec.Body.String(), "cleartext_refused")
	assert.Zero(t, v.reads.Load(), "the vault is not read for a refused request")
}

// 4. Egress: an allowed name that resolves to a private, loopback or
// metadata address is refused, including when the answer changes between
// the check and the dial.
func TestProxySecurity_ResolvedPrivateAddressRefused(t *testing.T) {
	for _, addr := range []string{"127.0.0.1", "10.0.0.5", "169.254.169.254", "::1", "::ffff:10.0.0.5", "100.64.0.1"} {
		t.Run(addr, func(t *testing.T) {
			s := &Server{Vault: &countingVault{cred: syntheticCred(t)}, Profile: ProxyProfile{
				Hosts:  []string{"api.example.com"},
				Routes: []ProxyRoute{{Path: "/", AuthInjection: AuthInjection{Value: "{{ secret." + secPath + " }}"}}},
			}}
			s.lookup = func(context.Context, string, string) ([]netip.Addr, error) {
				return []netip.Addr{netip.MustParseAddr(addr)}, nil
			}
			rec := httptest.NewRecorder()
			s.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "https://api.example.com/v1", nil))
			assert.Equal(t, http.StatusForbidden, rec.Code)
			assert.Contains(t, rec.Body.String(), "destination_refused")
		})
	}

	t.Run("rebinding between check and dial", func(t *testing.T) {
		var n atomic.Int32
		s := &Server{Vault: &countingVault{cred: syntheticCred(t)}, Profile: ProxyProfile{
			Hosts:  []string{"api.example.com"},
			Routes: []ProxyRoute{{Path: "/", AuthInjection: AuthInjection{Value: "{{ secret." + secPath + " }}"}}},
			SSRF:   ProxySsrf{ResolveAndVerifyEachRequest: true},
		}}
		s.lookup = func(context.Context, string, string) ([]netip.Addr, error) {
			if n.Add(1) == 1 {
				return []netip.Addr{netip.MustParseAddr("93.184.216.34")}, nil
			}
			return []netip.Addr{netip.MustParseAddr("169.254.169.254")}, nil
		}
		rec := httptest.NewRecorder()
		s.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "https://api.example.com/v1", nil))
		assert.Equal(t, http.StatusForbidden, rec.Code)
		assert.Contains(t, rec.Body.String(), "destination_refused")
		assert.GreaterOrEqual(t, n.Load(), int32(2), "the dial resolved again and checked that answer")
	})
}

// 5. Echo scrubbing: an upstream that reflects the credential, in any
// common encoding, in the body, a header or Location, or split across
// writes, hands the caller none of it.
func TestProxySecurity_EchoedCredentialScrubbed(t *testing.T) {
	for name, inj := range placements {
		t.Run(name, func(t *testing.T) {
			cred := syntheticCred(t)
			up := &recorder{}
			upSrv, port := tlsUpstream(t, up, func(w http.ResponseWriter, r *http.Request) {
				enc := encodings(cred)
				w.Header().Set("X-Echo", enc["raw"]+" "+enc["base64"])
				w.Header().Set("Location", "/next?k="+enc["percent"])
				w.Header().Set("X-Request", r.Header.Get("Authorization")+r.Header.Get("X-Api-Key")+r.URL.RawQuery)
				w.WriteHeader(http.StatusOK)
				for _, e := range enc {
					_, _ = io.WriteString(w, e+"\n")
				}
				// Split one copy across two flushed writes.
				_, _ = io.WriteString(w, cred[:7])
				w.(http.Flusher).Flush()
				_, _ = io.WriteString(w, cred[7:]+"\n")
			})
			s, _, roots := secProxy(t, cred, ProxyRoute{Path: "/", AuthInjection: inj}, []string{port}, upSrv)
			resp, err := proxyClient(t, s, roots, false).Get("https://localhost:" + port + "/echo")
			require.NoError(t, err)
			d := dumpResponse(t, resp)
			resp.Body.Close()
			assert.Equal(t, 1, up.count())
			assert.Contains(t, up.all(), func() string {
				if inj.Placement == "basic" {
					return base64.StdEncoding.EncodeToString([]byte("user:" + cred))
				}
				return cred
			}(), "the upstream did receive the credential")
			assertNoCredential(t, cred, "the response", d)
		})
	}
}

// 6. Masking levels that withhold the body return no body bytes and only
// the allowlisted headers.
func TestProxySecurity_WithheldBodyLevels(t *testing.T) {
	for _, level := range []MaskingLevel{MaskingLevelBlockBody, MaskingLevelMetadataOnly} {
		t.Run(string(level), func(t *testing.T) {
			cred := syntheticCred(t)
			upSrv, port := tlsUpstream(t, &recorder{}, func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				w.Header().Set("X-Private", "account-1234")
				w.Header().Set("Set-Cookie", "session=abc")
				_, _ = io.WriteString(w, `{"private":"response"}`)
			})
			s, _, roots := secProxy(t, cred, ProxyRoute{Path: "/", Masking: level}, []string{port}, upSrv)
			resp, err := proxyClient(t, s, roots, false).Get("https://localhost:" + port + "/x")
			require.NoError(t, err)
			body, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			assert.Equal(t, http.StatusOK, resp.StatusCode)
			assert.Empty(t, body)
			assert.Equal(t, "application/json", resp.Header.Get("Content-Type"))
			assert.Empty(t, resp.Header.Get("X-Private"))
			assert.Empty(t, resp.Header.Get("Set-Cookie"))
		})
	}
}

// 7. Route matching is on clean paths and segment boundaries.
func TestProxySecurity_RoutePathBoundary(t *testing.T) {
	cred := syntheticCred(t)
	up := &recorder{}
	upSrv, port := tlsUpstream(t, up, nil)
	s, _, roots := secProxy(t, cred, ProxyRoute{Path: "/v1/chat"}, []string{port}, upSrv)
	c := proxyClient(t, s, roots, false)
	for _, p := range []string{"/v1/chatx", "/v1/chat/../admin", "/v1/chat/%2e%2e/admin", "/v1/chat%2Fx", "/v1/chat//x", "/admin"} {
		req, err := http.NewRequest(http.MethodGet, "https://localhost:"+port+"/", nil)
		require.NoError(t, err)
		req.URL.Opaque = "//localhost:" + port + p // send the path exactly as written
		resp, err := c.Do(req)
		require.NoError(t, err, p)
		resp.Body.Close()
		assert.Contains(t, []int{http.StatusBadRequest, http.StatusForbidden}, resp.StatusCode, p)
	}
	assert.Zero(t, up.count(), "no request outside the route reached the upstream")

	resp, err := c.Get("https://localhost:" + port + "/v1/chat/completions")
	require.NoError(t, err)
	resp.Body.Close()
	assert.Equal(t, http.StatusOK, resp.StatusCode, "a path under the route still works")
}

// 8. The caller's proxy credential, Connection-listed headers and
// X-Keylatch-* headers never reach the upstream.
func TestProxySecurity_HopHeadersStripped(t *testing.T) {
	cred := syntheticCred(t)
	up := &recorder{}
	upSrv, port := tlsUpstream(t, up, nil)
	s, _, roots := secProxy(t, cred, ProxyRoute{Path: "/"}, []string{port}, upSrv)
	req, err := http.NewRequest(http.MethodGet, "https://localhost:"+port+"/x", nil)
	require.NoError(t, err)
	req.Header.Set("Proxy-Authorization", "Bearer tok")
	req.Header.Set("Connection", "X-Hop")
	req.Header.Set("X-Hop", "hop-value")
	req.Header.Set("X-Keylatch-Session", "internal")
	req.Header.Set("Authorization", "Bearer caller-supplied")
	resp, err := proxyClient(t, s, roots, false).Do(req)
	require.NoError(t, err)
	resp.Body.Close()
	require.Equal(t, 1, up.count())
	got := up.all()
	assert.NotContains(t, got, "Bearer tok")
	assert.NotContains(t, got, "hop-value")
	assert.NotContains(t, got, "internal")
	assert.NotContains(t, got, "caller-supplied")
	assert.Contains(t, got, "Bearer "+cred)
}

// The two regressions that used to sit behind the securitysuite tag.

func blockBodyProxyServer() *Server {
	return &Server{
		Token: "caller-token",
		Vault: &countingVault{cred: "synthetic-key"},
		Profile: ProxyProfile{
			Hosts: []string{"allowed.invalid"},
			Routes: []ProxyRoute{{
				Method:  "GET",
				Path:    "/api",
				Masking: MaskingLevelBlockBody,
				AuthInjection: AuthInjection{
					Placement: "header",
					Name:      "X-Api-Key",
					Value:     "{{ secret.default/ai/test/api_key }}",
				},
			}},
		},
	}
}

type stubTransport func(*http.Request) (*http.Response, error)

func (f stubTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func doProxyRequest(s *Server) *httptest.ResponseRecorder {
	r := httptest.NewRequest("GET", "https://allowed.invalid/api", nil)
	r.Header.Set("Proxy-Authorization", "Bearer caller-token")
	w := httptest.NewRecorder()
	s.ServeHTTP(w, r)
	return w
}

func TestSecurityRegression_ProxyRedirectDoesNotReenterHostAllowlist(t *testing.T) {
	s := blockBodyProxyServer()
	escaped := false
	s.httpClient().Transport = stubTransport(func(r *http.Request) (*http.Response, error) {
		if r.URL.Host == "allowed.invalid" {
			return &http.Response{
				StatusCode: 302,
				Header:     http.Header{"Location": []string{"https://outside.invalid/stolen"}},
				Body:       io.NopCloser(strings.NewReader("")),
				Request:    r,
			}, nil
		}
		escaped = r.Header.Get("X-Api-Key") == "synthetic-key"
		return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader("ok")), Request: r}, nil
	})
	doProxyRequest(s)
	if escaped {
		t.Fatal("redirect sent credential to host outside profile allowlist")
	}
}

func TestSecurityRegression_ProxyBlockBodyMaskingNotEnforced(t *testing.T) {
	s := blockBodyProxyServer()
	s.httpClient().Transport = stubTransport(func(r *http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader("private-response")), Request: r}, nil
	})
	w := doProxyRequest(s)
	if strings.Contains(w.Body.String(), "private-response") {
		t.Fatal("block_body route returned complete upstream response")
	}
}
