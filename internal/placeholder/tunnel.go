package placeholder

import (
	"bufio"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"time"
)

var errSNIMismatch = errors.New("SNI does not match the CONNECT target")

// Tunnel terminates the TLS of a CONNECT tunnel and serves the requests inside
// it. Both the session proxy and the gateway's GitHub listener open their
// tunnels through it, so the handshake, the server-name check and the
// authority a request is held to are the same for both.
type Tunnel struct {
	// Leaf returns the certificate the tunnel presents for host.
	Leaf func(host string) (*tls.Certificate, error)
	// SNIMismatch is told when the client's server name is not the CONNECT target.
	SNIMismatch func(host, port string)
}

// Serve takes over the connection of the CONNECT request to host:port,
// acknowledges it, and calls handle for each request the client sends inside
// the tunnel. It returns when the tunnel has ended.
func (t Tunnel) Serve(w http.ResponseWriter, host, port string, handle func(http.ResponseWriter, *http.Request)) {
	hj, ok := w.(http.Hijacker)
	if !ok {
		writeError(w, http.StatusInternalServerError, "hijack_unsupported", "connection cannot be taken over")
		return
	}
	conn, brw, err := hj.Hijack()
	if err != nil {
		return
	}
	defer func() { _ = conn.Close() }()
	if _, err := io.WriteString(conn, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		return
	}
	tc := tls.Server(&bufferedConn{Conn: conn, r: brw.Reader}, &tls.Config{
		MinVersion: tls.VersionTLS12,
		NextProtos: []string{"h2", "http/1.1"},
		GetCertificate: func(chi *tls.ClientHelloInfo) (*tls.Certificate, error) {
			if chi.ServerName != "" && !sniMatches(chi.ServerName, host) {
				if t.SNIMismatch != nil {
					t.SNIMismatch(host, port)
				}
				return nil, errSNIMismatch
			}
			return t.Leaf(host)
		},
	})
	_ = conn.SetDeadline(time.Now().Add(15 * time.Second))
	if err := tc.Handshake(); err != nil {
		return
	}
	_ = conn.SetDeadline(time.Time{})
	authority := net.JoinHostPort(host, port)
	serveConn(tc, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		handle(&authWriter{ResponseWriter: w, authority: authority}, r)
	}))
}

// sniMatches reports whether a client's server name is the tunnel's host,
// ignoring case and a trailing dot.
func sniMatches(serverName, host string) bool {
	return strings.EqualFold(strings.TrimSuffix(serverName, "."), strings.TrimSuffix(host, "."))
}

type bufferedConn struct {
	net.Conn
	r *bufio.Reader
}

func (c *bufferedConn) Read(p []byte) (int, error) { return c.r.Read(p) }

// authWriter carries the tunnel's authority to the observation sites.
type authWriter struct {
	http.ResponseWriter
	authority string
}

func (a *authWriter) Unwrap() http.ResponseWriter { return a.ResponseWriter }

func (a *authWriter) Flush() { _ = http.NewResponseController(a.ResponseWriter).Flush() }

func authorityOf(w http.ResponseWriter) string {
	if a, ok := w.(*authWriter); ok {
		return a.authority
	}
	return ""
}

func hostMatches(reqHost, host, port string) bool {
	h, p, ok := splitTarget(reqHost)
	return ok && h == host && p == port
}

// Reasons a request inside a tunnel is turned away for not addressing the
// tunnel's own authority.
const (
	reasonAbsoluteForm = "absolute_form"
	reasonMisdirected  = "misdirected"
)

// Misaddressed reports why a request read inside the tunnel to host:port may
// not be served: its target is in absolute form, or its Host names another
// host or port. It is empty when the request addresses the tunnel itself.
func Misaddressed(r *http.Request, host, port string) string {
	switch {
	case strings.Contains(r.RequestURI, "://"):
		return reasonAbsoluteForm
	case !hostMatches(r.Host, host, port):
		return reasonMisdirected
	}
	return ""
}

// RefuseMisaddressed answers a request Misaddressed turned away and returns
// the status it sent.
func RefuseMisaddressed(w http.ResponseWriter, reason string) int {
	if reason == reasonAbsoluteForm {
		writeError(w, http.StatusBadRequest, "bad_request", "absolute-form request target inside a tunnel")
		return http.StatusBadRequest
	}
	writeError(w, http.StatusMisdirectedRequest, "misdirected_request", "the request authority differs from the tunnel's host")
	return http.StatusMisdirectedRequest
}
