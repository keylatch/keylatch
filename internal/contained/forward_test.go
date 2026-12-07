package contained

import (
	"encoding/base64"
	"errors"
	"io"
	"net"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A connection still open through the forwarder when its listener closes, the
// child's side and the far side, is closed and Forward returns.
func TestForwardClosesOpenConnectionsWithItsListener(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	far := make(chan net.Conn, 1)
	returned := make(chan struct{})
	go func() {
		defer close(returned)
		Forward(l, func() (net.Conn, error) {
			a, b := net.Pipe()
			far <- b
			return a, nil
		})
	}()

	child, err := net.Dial("tcp", l.Addr().String())
	require.NoError(t, err)
	defer func() { _ = child.Close() }()
	upstream := <-far
	go func() { _, _ = upstream.Write([]byte("up")) }()
	buf := make([]byte, 2)
	_ = child.SetReadDeadline(time.Now().Add(5 * time.Second))
	_, err = child.Read(buf)
	require.NoError(t, err, "the connection carries bytes while the listener is open")

	require.NoError(t, l.Close())
	select {
	case <-returned:
	case <-time.After(5 * time.Second):
		t.Fatal("Forward did not return after its listener closed")
	}
	_ = child.SetReadDeadline(time.Now().Add(5 * time.Second))
	_, err = child.Read(buf)
	var ne net.Error
	assert.Error(t, err)
	assert.False(t, errors.As(err, &ne) && ne.Timeout(), "the child's connection was closed, not left open: %v", err)
	_ = upstream.SetReadDeadline(time.Now().Add(5 * time.Second))
	_, err = upstream.Read(buf)
	assert.Error(t, err)
	assert.False(t, errors.As(err, &ne) && ne.Timeout(), "the far side was closed too: %v", err)
}

// A forwarder on a loopback every account can reach pipes a connection only when
// it carries the run's password, and the password goes no further.
func TestForwardAuthenticatedWantsTheRunsPassword(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer func() { _ = l.Close() }()
	got := make(chan string, 4)
	go ForwardAuthenticated(l, func() (net.Conn, error) {
		a, b := net.Pipe()
		go func() {
			buf := make([]byte, 4096)
			n, _ := b.Read(buf)
			got <- string(buf[:n])
			_, _ = b.Write([]byte("HTTP/1.1 200 OK\r\n\r\n"))
			_ = b.Close()
		}()
		return a, nil
	}, "s3cret")

	send := func(headers string) string {
		c, err := net.Dial("tcp", l.Addr().String())
		require.NoError(t, err)
		defer func() { _ = c.Close() }()
		_ = c.SetDeadline(time.Now().Add(5 * time.Second))
		_, _ = io.WriteString(c, "CONNECT api.example:443 HTTP/1.1\r\nHost: api.example:443\r\n"+headers+"\r\n")
		b, _ := io.ReadAll(c)
		return string(b)
	}
	basic := func(pass string) string {
		return "Proxy-Authorization: Basic " + base64.StdEncoding.EncodeToString([]byte("keylatch:"+pass)) + "\r\n"
	}

	for name, headers := range map[string]string{"none": "", "a wrong password": basic("nope"), "another scheme": "Proxy-Authorization: Bearer s3cret\r\n"} {
		assert.Contains(t, send(headers), "407", name)
	}
	assert.Len(t, got, 0, "a refused connection reaches nothing")

	assert.Contains(t, send(basic("s3cret")), "200 OK")
	seen := <-got
	assert.Contains(t, seen, "CONNECT api.example:443")
	assert.NotContains(t, strings.ToLower(seen), "proxy-authorization", "the password stays at the forwarder")
	assert.NotContains(t, seen, "s3cret")
}

// A dial that never returns does not hold the end of the forwarder.
func TestForwardEndsWhileADialIsBlocked(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	blocked := make(chan struct{})
	release := make(chan struct{})
	defer close(release)
	returned := make(chan struct{})
	go func() {
		defer close(returned)
		Forward(l, func() (net.Conn, error) {
			close(blocked)
			<-release
			return nil, errors.New("never")
		})
	}()
	c, err := net.Dial("tcp", l.Addr().String())
	require.NoError(t, err)
	defer func() { _ = c.Close() }()
	<-blocked
	require.NoError(t, l.Close())
	select {
	case <-returned:
	case <-time.After(5 * time.Second):
		t.Fatal("Forward waited for a dial that does not return")
	}
}

// Connections that never show the password are capped and short, so the account
// that opens them cannot hold the forwarder's goroutines.
func TestForwardAuthenticatedCapsConnectionsThatStaySilent(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer func() { _ = l.Close() }()
	go ForwardAuthenticated(l, func() (net.Conn, error) { return nil, errors.New("no upstream") }, "s3cret")
	var silent []net.Conn
	for range maxUnauthenticated + 8 {
		c, err := net.Dial("tcp", l.Addr().String())
		require.NoError(t, err)
		silent = append(silent, c)
	}
	closed := 0
	for _, c := range silent {
		_ = c.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
		if _, err := c.Read(make([]byte, 1)); err != nil && !os.IsTimeout(err) {
			closed++
		}
		_ = c.Close()
	}
	assert.GreaterOrEqual(t, closed, 8, "the connections beyond the cap were closed at once")
}

// The head is read to a limit before the password is shown, and what was read
// beyond it is not lost.
func TestForwardAuthenticatedBoundsTheHeadAndKeepsWhatFollowsIt(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer func() { _ = l.Close() }()
	got := make(chan string, 2)
	go ForwardAuthenticated(l, func() (net.Conn, error) {
		a, b := net.Pipe()
		go func() {
			buf := make([]byte, 4096)
			n, _ := io.ReadAtLeast(b, buf, 40)
			got <- string(buf[:n])
			_ = b.Close()
		}()
		return a, nil
	}, "s3cret")

	c, err := net.Dial("tcp", l.Addr().String())
	require.NoError(t, err)
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	_, _ = io.WriteString(c, "GET http://x/ HTTP/1.1\r\nX: "+strings.Repeat("a", maxProxyHead)+"\r\n")
	_, _ = io.ReadAll(c)
	_ = c.Close()
	assert.Len(t, got, 0, "an endless header line reaches nothing")

	c, err = net.Dial("tcp", l.Addr().String())
	require.NoError(t, err)
	defer func() { _ = c.Close() }()
	auth := base64.StdEncoding.EncodeToString([]byte("keylatch:s3cret"))
	_, _ = io.WriteString(c, "CONNECT h:443 HTTP/1.1\r\nProxy-Authorization: Basic "+auth+"\r\n\r\nTLSBYTESAFTERTHEHEAD")
	seen := <-got
	assert.Contains(t, seen, "TLSBYTESAFTERTHEHEAD", "bytes sent right behind the head are forwarded")
	assert.NotContains(t, strings.ToLower(seen), "proxy-authorization")
}
