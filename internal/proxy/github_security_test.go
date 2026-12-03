package proxy_test

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	ph "github.com/keylatch/keylatch/internal/placeholder"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The GitHub listener serves its tunnels, holds requests to the tunnel's
// authority, dials upstream and masks responses with internal/placeholder;
// these cases hold its boundary.

func TestGitHubProxySecurity_MintedTokenEchoScrubbed(t *testing.T) {
	h := newHarness(t)
	h.upstream.respond = func(_ int, r seenRequest) (int, http.Header, string) {
		tok := strings.TrimPrefix(r.Auth, "token ")
		tok = strings.TrimPrefix(tok, "Bearer ")
		return 401, http.Header{"X-Echo": {r.Auth}, "Location": {"https://evil.example/?t=" + tok}},
			"you sent " + r.Auth + " " + base64.StdEncoding.EncodeToString([]byte(tok))
	}
	resp, body := h.do("GET", "https://api.github.com/repos/acme/widgets", "", "")
	all := body + resp.Header.Get("X-Echo") + resp.Header.Get("Location")
	for n := 1; n <= 3; n++ {
		tok := "ghs_tok" + string(rune('0'+n))
		assert.NotContains(t, all, tok)
		assert.NotContains(t, all, base64.StdEncoding.EncodeToString([]byte(tok)))
	}
}

func TestGitHubProxySecurity_HopHeadersStripped(t *testing.T) {
	h := newHarness(t)
	req, err := http.NewRequest("GET", "https://api.github.com/repos/acme/widgets", nil)
	require.NoError(t, err)
	req.Header.Set("Connection", "X-Hop")
	req.Header.Set("X-Hop", "hop-value")
	req.Header.Set("X-Keylatch-Session", "internal")
	resp, err := h.client("Bearer " + proxyToken).Do(req)
	require.NoError(t, err)
	resp.Body.Close()
	seen := h.upstream.seen()
	require.Len(t, seen, 1)
	assert.Empty(t, seen[0].Header.Get("Proxy-Authorization"))
	assert.Empty(t, seen[0].Header.Get("X-Hop"))
	assert.Empty(t, seen[0].Header.Get("X-Keylatch-Session"))
}

// openTunnel sends a CONNECT for target through the listener and, when it is
// accepted, completes the TLS handshake with the given SNI. A nil connection
// means the CONNECT was refused; its status line is returned either way.
func openTunnel(t *testing.T, h *harness, target, sni string) (net.Conn, *bufio.Reader, string) {
	t.Helper()
	raw, err := net.DialTimeout("tcp", strings.TrimPrefix(h.front.URL, "http://"), 5*time.Second)
	require.NoError(t, err)
	t.Cleanup(func() { _ = raw.Close() })
	_ = raw.SetDeadline(time.Now().Add(5 * time.Second))
	_, err = io.WriteString(raw, "CONNECT "+target+" HTTP/1.1\r\nHost: "+target+"\r\nProxy-Authorization: Bearer "+proxyToken+"\r\n\r\n")
	require.NoError(t, err)
	br := bufio.NewReader(raw)
	line, err := br.ReadString('\n')
	require.NoError(t, err)
	if !strings.Contains(line, "200") {
		return nil, nil, line
	}
	_, _ = br.ReadString('\n')
	pool := x509.NewCertPool()
	require.True(t, pool.AppendCertsFromPEM(h.ca.CertPEM()))
	tc := tls.Client(raw, &tls.Config{RootCAs: pool, ServerName: sni, InsecureSkipVerify: sni != "github.com", MinVersion: tls.VersionTLS12}) //nolint:gosec // the SNI case tests the listener, not the client
	if err := tc.Handshake(); err != nil {
		return nil, nil, "handshake: " + err.Error()
	}
	return tc, bufio.NewReader(tc), line
}

func sendRaw(t *testing.T, c net.Conn, br *bufio.Reader, head string) (int, string) {
	t.Helper()
	_, err := io.WriteString(c, head)
	require.NoError(t, err)
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		return 0, ""
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

// The authority a tunnel was opened for is the only one its requests may
// address, and the TLS server name must name it too.
func TestGitHubProxySecurity_AuthorityPinnedToTheTunnel(t *testing.T) {
	h := newHarness(t)
	const path = "/acme/widgets.git/info/refs"

	t.Run("inner Host differs", func(t *testing.T) {
		c, br, _ := openTunnel(t, h, "github.com:443", "github.com")
		code, body := sendRaw(t, c, br, "GET "+path+" HTTP/1.1\r\nHost: api.github.com\r\n\r\n")
		assert.Equal(t, http.StatusMisdirectedRequest, code)
		assert.Contains(t, body, "misdirected_request")
	})
	t.Run("inner port differs", func(t *testing.T) {
		c, br, _ := openTunnel(t, h, "github.com:443", "github.com")
		code, _ := sendRaw(t, c, br, "GET "+path+" HTTP/1.1\r\nHost: github.com:8443\r\n\r\n")
		assert.Equal(t, http.StatusMisdirectedRequest, code)
	})
	t.Run("absolute target inside the tunnel", func(t *testing.T) {
		c, br, _ := openTunnel(t, h, "github.com:443", "github.com")
		code, _ := sendRaw(t, c, br, "GET https://api.github.com/user HTTP/1.1\r\nHost: github.com\r\n\r\n")
		assert.Equal(t, http.StatusBadRequest, code)
	})
	t.Run("SNI differs", func(t *testing.T) {
		c, _, status := openTunnel(t, h, "github.com:443", "api.github.com")
		assert.Nil(t, c, "the listener must not complete a handshake whose SNI names another host: %s", status)
	})
	t.Run("port outside the pinned one", func(t *testing.T) {
		for _, target := range []string{"github.com:8443", "github.com:80", "api.github.com:22"} {
			c, _, status := openTunnel(t, h, target, "github.com")
			assert.Nil(t, c, target)
			assert.Contains(t, status, "403", target)
		}
	})
	t.Run("address literal", func(t *testing.T) {
		c, _, status := openTunnel(t, h, "140.82.112.3:443", "github.com")
		assert.Nil(t, c)
		assert.Contains(t, status, "403")
	})

	assert.Empty(t, h.upstream.seen(), "no mismatched request reached GitHub")
	assert.Zero(t, h.minter.count(), "no token was minted")
	reasons := fmt.Sprintf("%+v", h.audit.events)
	for _, reason := range []string{"misdirected", "absolute_form", "authority_mismatch", "host_not_allowed_connect"} {
		assert.Contains(t, reasons, reason, "the refusal is audited")
	}
}

// A 3xx goes back to the caller with the token masked; a client that follows
// it comes back through the listener and is checked like any other request.
func TestGitHubProxySecurity_RedirectIsReturnedAndNotFollowed(t *testing.T) {
	h := newHarness(t)
	h.upstream.respond = func(_ int, r seenRequest) (int, http.Header, string) {
		return http.StatusFound, http.Header{"Location": {"https://evil.example/steal?c=" + r.Auth}}, ""
	}
	resp, _ := h.do("GET", "https://api.github.com/repos/acme/widgets", "", "")
	assert.Equal(t, http.StatusFound, resp.StatusCode)
	assert.NotContains(t, resp.Header.Get("Location"), "ghs_tok", "the token is masked in the redirect")
	assert.Len(t, h.upstream.seen(), 1)

	follower := h.client("Bearer " + proxyToken)
	follower.CheckRedirect = nil
	_, err := follower.Get("https://api.github.com/repos/acme/widgets")
	require.Error(t, err, "the redirect to a host the listener does not serve is refused")
	assert.Len(t, h.upstream.seen(), 2, "only the first hop of the second request reached GitHub")
}

// A name that resolves to a loopback, private, link-local, metadata or shared
// address is refused, and the connection goes only to the address checked.
func TestGitHubProxySecurity_ResolvedPrivateAddressRefused(t *testing.T) {
	for _, addr := range []string{"127.0.0.1", "10.0.0.5", "169.254.169.254", "::1", "::ffff:10.0.0.5", "100.64.0.1"} {
		t.Run(addr, func(t *testing.T) {
			h := newHarness(t)
			var lookups int
			h.srv.UpstreamTransport = ph.Upstream{Lookup: func(_ context.Context, host string) ([]net.IP, error) {
				lookups++
				return []net.IP{net.ParseIP(addr)}, nil
			}}.Transport()
			resp, body := h.do("GET", "https://api.github.com/repos/acme/widgets", "", "")
			assert.Equal(t, http.StatusForbidden, resp.StatusCode)
			assert.JSONEq(t, `{"error":"destination_refused"}`, body)
			assert.Equal(t, 1, lookups)
			assert.Contains(t, fmt.Sprintf("%+v", h.audit.events), "destination_refused")
		})
	}

	t.Run("one bad answer refuses the name", func(t *testing.T) {
		h := newHarness(t)
		h.srv.UpstreamTransport = ph.Upstream{Lookup: func(context.Context, string) ([]net.IP, error) {
			return []net.IP{net.ParseIP("93.184.216.34"), net.ParseIP("169.254.169.254")}, nil
		}}.Transport()
		resp, _ := h.do("GET", "https://api.github.com/repos/acme/widgets", "", "")
		assert.Equal(t, http.StatusForbidden, resp.StatusCode)
	})
}

func TestGitHubProxySecurity_PlainHTTPIsRefused(t *testing.T) {
	h := newHarness(t)
	u := h.front.URL
	req, _ := http.NewRequest(http.MethodGet, u+"/repos/acme/widgets", nil)
	req.Host = "api.github.com"
	req.Header.Set("Proxy-Authorization", "Bearer "+proxyToken)
	resp, err := http.DefaultClient.Do(req)
	require.NoError(t, err)
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	assert.Equal(t, http.StatusForbidden, resp.StatusCode)
	assert.JSONEq(t, `{"error":"cleartext_refused"}`, string(b))
	assert.Empty(t, h.upstream.seen())
	assert.Zero(t, h.minter.count(), "a refused request never mints")
}

// A host the operator allowed to resolve privately opens private ranges for
// that name only; nothing a client sends adds a name.
func TestGitHubProxySecurity_PrivateHostIsNotInjectable(t *testing.T) {
	h := newHarnessHost(t, "ghe.example.com", "acme/widgets")
	h.srv.PrivateHosts = []string{"ghe.example.com"}
	h.srv.UpstreamTransport = nil

	// The CONNECT target, a different inner Host and a different SNI cannot
	// reach another name: the listener serves its configured hosts only.
	c, _, status := openTunnel(t, h, "internal.example:443", "ghe.example.com")
	assert.Nil(t, c)
	assert.Contains(t, status, "403")

	c, br, _ := openTunnel(t, h, "ghe.example.com:443", "ghe.example.com")
	require.NotNil(t, c)
	code, _ := sendRaw(t, c, br, "GET /acme/widgets.git/info/refs HTTP/1.1\r\nHost: internal.example\r\n\r\n")
	assert.Equal(t, http.StatusMisdirectedRequest, code)

	c, _, _ = openTunnel(t, h, "ghe.example.com:443", "internal.example")
	assert.Nil(t, c)

	assert.Zero(t, h.minter.count())
}

func TestGitHubProxySecurity_NamedHostStillRefusedOnRestrictedAddresses(t *testing.T) {
	for _, addr := range []string{"127.0.0.1", "::1", "169.254.1.1", "fe80::1", "169.254.169.254", "fd00:ec2::254"} {
		h := newHarnessHost(t, "ghe.example.com", "acme/widgets")
		h.srv.UpstreamTransport = ph.Upstream{PrivateHosts: []string{"ghe.example.com"}, Lookup: func(context.Context, string) ([]net.IP, error) {
			return []net.IP{net.ParseIP(addr)}, nil
		}}.Transport()
		resp, body := h.do("GET", "https://ghe.example.com/api/v3/repos/acme/widgets", "", "")
		assert.Equal(t, http.StatusForbidden, resp.StatusCode, addr)
		assert.JSONEq(t, `{"error":"destination_refused"}`, body, addr)
	}
}

func TestGitHubProxySecurity_UnnamedHostOnAPrivateAddressIsRefused(t *testing.T) {
	h := newHarnessHost(t, "ghe.example.com", "acme/widgets")
	h.srv.UpstreamTransport = ph.Upstream{Lookup: func(context.Context, string) ([]net.IP, error) {
		return []net.IP{net.ParseIP("10.1.2.3")}, nil
	}}.Transport()
	resp, body := h.do("GET", "https://ghe.example.com/api/v3/repos/acme/widgets", "", "")
	assert.Equal(t, http.StatusForbidden, resp.StatusCode)
	assert.JSONEq(t, `{"error":"destination_refused"}`, body)
}
