package contained

import (
	"bufio"
	"bytes"
	"io"
	"net"
	"strings"
	"time"

	"github.com/keylatch/keylatch/internal/egress"
	"github.com/keylatch/keylatch/internal/placeholder"
)

// maxRequestLine bounds the first line read to route a connection.
const maxRequestLine = 8 << 10

// Router serves the connections of a run's forwarder. A CONNECT to a host the
// placeholder session is bound to and the policy allows ends in the session,
// which swaps the real value in for the child's placeholder; every other
// connection goes to the egress proxy, which carries no credential.
type Router struct {
	Proxy   *egress.Proxy
	Session *placeholder.Session
}

type peekedConn struct {
	net.Conn
	r io.Reader
}

func (c *peekedConn) Read(p []byte) (int, error) { return c.r.Read(p) }

// ServeConn routes one connection and returns when it ends.
func (rt Router) ServeConn(conn net.Conn) {
	r := bufio.NewReaderSize(conn, maxRequestLine)
	_ = conn.SetReadDeadline(time.Now().Add(30 * time.Second))
	// The line is consumed to learn the target and replayed in front of the rest.
	line, _ := r.ReadSlice('\n')
	head := append([]byte(nil), line...)
	_ = conn.SetReadDeadline(time.Time{})
	c := &peekedConn{Conn: conn, r: io.MultiReader(bytes.NewReader(head), r)}
	if authority, ok := connectTarget(string(head)); ok && rt.Session != nil && rt.admits(authority) {
		rt.Session.Serve(c)
		return
	}
	rt.Proxy.ServeConn(c)
}

func (rt Router) admits(authority string) bool {
	host, port, err := net.SplitHostPort(authority)
	if err != nil {
		host, port = authority, "443"
	}
	return rt.Proxy.Allowed(host, port) && rt.Session.Binds(net.JoinHostPort(host, port))
}

// connectTarget returns the authority of a "CONNECT host:port HTTP/1.1" line.
func connectTarget(line string) (string, bool) {
	f := strings.Fields(line)
	if len(f) < 2 || f[0] != "CONNECT" {
		return "", false
	}
	return f[1], true
}
