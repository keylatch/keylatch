//go:build !windows

package control

import (
	"bufio"
	"encoding/base64"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func connectThroughForwarder(t *testing.T, addr, authHeader string) string {
	t.Helper()
	conn, err := net.Dial("tcp", addr)
	require.NoError(t, err)
	defer func() { _ = conn.Close() }()
	req := "CONNECT api.stripe.com:443 HTTP/1.1\r\nHost: api.stripe.com:443\r\n" + authHeader + "\r\n"
	_, err = io.WriteString(conn, req)
	require.NoError(t, err)
	require.NoError(t, conn.SetReadDeadline(time.Now().Add(5*time.Second)))
	status, _ := bufio.NewReader(conn).ReadString('\n')
	return status
}

func proxySession(t *testing.T) (*Client, Response) {
	t.Helper()
	cfgEnv, _, _ := startPlaceholderDaemon(t)
	c, err := NewClient(lookupOf(cfgEnv))
	require.NoError(t, err)
	resp, err := c.RunSession(RunRequest{Connection: "stripe", Command: []string{"true"}})
	require.NoError(t, err)
	require.True(t, resp.OK, resp.Error)
	return c, resp
}

func TestProxyForwarderRequiresTheRunsCredentials(t *testing.T) {
	c, resp := proxySession(t)
	addr, userinfo, stop, err := c.ForwardHTTPProxy(resp.Session.ProxyID)
	require.NoError(t, err)
	defer stop()
	user, nonce, ok := strings.Cut(userinfo, ":")
	require.True(t, ok)
	assert.Equal(t, ProxyUser, user)
	assert.Len(t, nonce, 32)

	basic := func(u string) string {
		return "Proxy-Authorization: Basic " + base64.StdEncoding.EncodeToString([]byte(u)) + "\r\n"
	}
	assert.Contains(t, connectThroughForwarder(t, addr, ""), "407", "a process with no credentials gets nothing")
	assert.Contains(t, connectThroughForwarder(t, addr, basic(ProxyUser+":wrong")), "407")
	assert.Contains(t, connectThroughForwarder(t, addr, basic("other:"+nonce)), "407")
	assert.Contains(t, connectThroughForwarder(t, addr, basic(userinfo)), "200", "the child's own credentials open the session")

	_, other, stopOther, err := c.ForwardHTTPProxy(resp.Session.ProxyID)
	require.NoError(t, err)
	defer stopOther()
	assert.NotEqual(t, userinfo, other, "each forwarder has its own credentials")
}

func TestProxyForwarderStripsTheCredentialsFromWhatItForwards(t *testing.T) {
	c, resp := proxySession(t)
	addr, userinfo, stop, err := c.ForwardHTTPProxy(resp.Session.ProxyID)
	require.NoError(t, err)
	defer stop()
	conn, err := net.Dial("tcp", addr)
	require.NoError(t, err)
	defer func() { _ = conn.Close() }()
	// The credentials sit between other headers; the daemon still sees a
	// well-formed CONNECT and answers it.
	head := "CONNECT api.stripe.com:443 HTTP/1.1\r\nHost: api.stripe.com:443\r\nProxy-Authorization: Basic " +
		base64.StdEncoding.EncodeToString([]byte(userinfo)) + "\r\nUser-Agent: test\r\n\r\n"
	_, err = io.WriteString(conn, head)
	require.NoError(t, err)
	require.NoError(t, conn.SetReadDeadline(time.Now().Add(5*time.Second)))
	status, err := bufio.NewReader(conn).ReadString('\n')
	require.NoError(t, err)
	assert.Contains(t, status, "200")
}
