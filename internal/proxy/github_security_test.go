package proxy_test

import (
	"bufio"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The GitHub App proxy shares the CONNECT, authority and response path with
// the generic routes; these cases hold its boundary.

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

func TestGitHubProxySecurity_InnerHostMismatchRefused(t *testing.T) {
	h := newHarness(t)
	raw, err := net.DialTimeout("tcp", strings.TrimPrefix(h.front.URL, "http://"), 5*time.Second)
	require.NoError(t, err)
	defer raw.Close()
	_ = raw.SetDeadline(time.Now().Add(5 * time.Second))
	_, err = io.WriteString(raw, "CONNECT github.com:443 HTTP/1.1\r\nHost: github.com:443\r\nProxy-Authorization: Bearer "+proxyToken+"\r\n\r\n")
	require.NoError(t, err)
	br := bufio.NewReader(raw)
	line, err := br.ReadString('\n')
	require.NoError(t, err)
	require.Contains(t, line, "200")
	_, _ = br.ReadString('\n')
	pool := x509.NewCertPool()
	require.True(t, pool.AppendCertsFromPEM(h.ca.CertPEM()))
	tc := tls.Client(raw, &tls.Config{RootCAs: pool, ServerName: "github.com", MinVersion: tls.VersionTLS12})
	require.NoError(t, tc.Handshake())
	_, err = io.WriteString(tc, "GET /acme/widgets.git/info/refs HTTP/1.1\r\nHost: api.github.com\r\n\r\n")
	require.NoError(t, err)
	resp, err := http.ReadResponse(bufio.NewReader(tc), nil)
	require.NoError(t, err)
	resp.Body.Close()
	assert.Equal(t, http.StatusMisdirectedRequest, resp.StatusCode)
	assert.Empty(t, h.upstream.seen(), "nothing reached GitHub")
	assert.Zero(t, h.minter.count(), "no token was minted")
}
