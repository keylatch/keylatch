package contained

import (
	"bufio"
	"bytes"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"io"
	"net"
	"net/textproto"
	"strings"
	"sync"
	"time"
)

// Forward accepts connections on l and pipes each one to a fresh connection
// from dial until l is closed. It is the namespace's only way out: the child
// connects to the loopback listener and the bytes reach the daemon's egress
// proxy. When l is closed every connection it accepted is closed too, and
// Forward returns once their goroutines have.
func Forward(l net.Listener, dial func() (net.Conn, error)) { forward(l, dial, "") }

// ForwardAuthenticated is Forward for a listener on the host's own loopback,
// which every account of the machine can connect to: a connection is piped
// only when its first request carries Proxy-Authorization with token as the
// password, and the header goes no further. Any other gets a 407 and is closed.
func ForwardAuthenticated(l net.Listener, dial func() (net.Conn, error), token string) {
	forward(l, dial, token)
}

const (
	// maxUnauthenticated bounds the connections of an authenticated forwarder
	// that have not yet shown the password: any account of the machine can open
	// them, so they are few and short.
	maxUnauthenticated = 32
	preAuthTimeout     = 5 * time.Second
)

func forward(l net.Listener, dial func() (net.Conn, error), token string) {
	live := liveConns{stop: make(chan struct{})}
	defer live.closeAll()
	pending := make(chan struct{}, maxUnauthenticated)
	for {
		in, err := l.Accept()
		if err != nil {
			return
		}
		if token != "" {
			select {
			case pending <- struct{}{}:
			default:
				_ = in.Close()
				continue
			}
		}
		if !live.track(in, true) {
			_ = in.Close()
			return
		}
		go func() {
			defer live.wg.Done()
			defer live.drop(in)
			client := net.Conn(in)
			if token != "" {
				var ok bool
				client, ok = admit(in, token)
				<-pending
				if !ok {
					return
				}
			}
			out, err := live.dial(dial)
			if err != nil {
				return
			}
			if !live.track(out, false) {
				_ = out.Close()
				return
			}
			defer live.drop(out)
			pipe(client, out)
		}()
	}
}

// liveConns tracks the connections of one Forward.
type liveConns struct {
	mu     sync.Mutex
	conns  map[net.Conn]struct{}
	closed bool
	wg     sync.WaitGroup
	// stop is closed when the forwarder ends, to abandon a dial under way.
	stop chan struct{}
}

var errForwardStopped = errors.New("contained: the forwarder ended")

// dial runs dial, and gives up on it when the forwarder ends: a dial that
// blocks would otherwise hold the end of the run. Its connection, if it comes,
// is closed.
func (s *liveConns) dial(dial func() (net.Conn, error)) (net.Conn, error) {
	type result struct {
		c   net.Conn
		err error
	}
	res := make(chan result, 1)
	go func() {
		c, err := dial()
		res <- result{c, err}
	}()
	select {
	case r := <-res:
		return r.c, r.err
	case <-s.stop:
		go func() {
			if r := <-res; r.c != nil {
				_ = r.c.Close()
			}
		}()
		return nil, errForwardStopped
	}
}

// track records c, and counts the goroutine that serves it when it is one,
// unless the set is closed.
func (s *liveConns) track(c net.Conn, serving bool) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return false
	}
	if s.conns == nil {
		s.conns = map[net.Conn]struct{}{}
	}
	s.conns[c] = struct{}{}
	if serving {
		s.wg.Add(1)
	}
	return true
}

func (s *liveConns) drop(c net.Conn) {
	s.mu.Lock()
	delete(s.conns, c)
	s.mu.Unlock()
	_ = c.Close()
}

func (s *liveConns) closeAll() {
	s.mu.Lock()
	s.closed = true
	close(s.stop)
	for c := range s.conns {
		_ = c.Close()
	}
	s.mu.Unlock()
	s.wg.Wait()
}

// pipe copies both ways and returns once both directions have ended.
func pipe(a, b net.Conn) {
	var wg sync.WaitGroup
	wg.Add(2)
	half := func(dst, src net.Conn) {
		defer wg.Done()
		_, _ = io.Copy(dst, src)
		if cw, ok := dst.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		} else {
			_ = dst.SetReadDeadline(time.Now())
		}
	}
	go half(a, b)
	go half(b, a)
	wg.Wait()
	_ = a.Close()
	_ = b.Close()
}

// maxProxyHead bounds the request head read to authenticate a connection.
const maxProxyHead = 16 << 10

// admit reads the first request head of in and returns a connection that
// replays it without its Proxy-Authorization header, or false after refusing
// the connection. The egress proxy behind the forwarder answers one request per
// connection and removes the header itself, so no later request of a connection
// carries it anywhere.
func admit(in net.Conn, token string) (net.Conn, bool) {
	refuse := func() (net.Conn, bool) {
		_, _ = io.WriteString(in, "HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"keylatch\"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
		return nil, false
	}
	_ = in.SetReadDeadline(time.Now().Add(preAuthTimeout))
	// Nothing past maxProxyHead is read before the password is shown: a header
	// line has no end of its own, and the reader would buffer it for as long as
	// the connection sends it.
	br := bufio.NewReaderSize(&headReader{r: in, left: maxProxyHead}, 4<<10)
	tp := textproto.NewReader(br)
	var head bytes.Buffer
	line, err := tp.ReadLine()
	if err != nil {
		return nil, false
	}
	head.WriteString(line + "\r\n")
	authorized := false
	for head.Len() < maxProxyHead {
		line, err = tp.ReadLine()
		if err != nil {
			return nil, false
		}
		if line == "" {
			head.WriteString("\r\n")
			if !authorized {
				return refuse()
			}
			_ = in.SetReadDeadline(time.Time{})
			// What was read ahead of the head is replayed, then the connection.
			ahead, _ := br.Peek(br.Buffered())
			return &prefixedConn{Conn: in, r: io.MultiReader(&head, bytes.NewReader(append([]byte(nil), ahead...)), in)}, true
		}
		name, value, _ := strings.Cut(line, ":")
		if strings.EqualFold(strings.TrimSpace(name), "Proxy-Authorization") {
			authorized = authorized || validProxyCredential(strings.TrimSpace(value), token)
			continue
		}
		head.WriteString(line + "\r\n")
	}
	return nil, false
}

// headReader reads at most left bytes from r.
type headReader struct {
	r    io.Reader
	left int
}

func (h *headReader) Read(p []byte) (int, error) {
	if h.left <= 0 {
		return 0, errors.New("contained: the request head is too long")
	}
	if len(p) > h.left {
		p = p[:h.left]
	}
	n, err := h.r.Read(p)
	h.left -= n
	return n, err
}

func validProxyCredential(value, token string) bool {
	scheme, encoded, ok := strings.Cut(value, " ")
	if !ok || !strings.EqualFold(scheme, "Basic") {
		return false
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(encoded))
	if err != nil {
		return false
	}
	_, password, ok := strings.Cut(string(raw), ":")
	return ok && subtle.ConstantTimeCompare([]byte(password), []byte(token)) == 1
}

// prefixedConn reads from r, which holds what was read ahead, then the rest of
// the connection.
type prefixedConn struct {
	net.Conn
	r io.Reader
}

func (c *prefixedConn) Read(p []byte) (int, error) { return c.r.Read(p) }

func (c *prefixedConn) CloseWrite() error {
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return nil
}
