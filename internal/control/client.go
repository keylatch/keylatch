package control

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/user"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/keylatch/keylatch/internal/brokerapi"
	"github.com/keylatch/keylatch/internal/llmcontext"
	"github.com/keylatch/keylatch/internal/paths"
	"github.com/keylatch/keylatch/internal/version"
)

// LocalEnv set to 1 makes the CLI act on local state instead of asking the
// daemon. The daemon sets it for the verbs it runs on a caller's behalf.
const LocalEnv = "KEYLATCH_LOCAL"

const maxResponse = 32 << 20

// ErrNoDaemon is returned when no daemon answers on the control socket.
var ErrNoDaemon = errors.New("control: no daemon on the control socket")

// ErrBrokerUnreachable is returned when the system broker's socket exists but
// no daemon answers on it. The client does not fall back to local key files:
// with a broker installed they are not where the keys are.
var ErrBrokerUnreachable = errors.New("control: the system broker socket exists but the daemon does not answer; start it with 'sudo systemctl start keylatchd.socket'")

// lookupBrokerUID resolves the account the system broker runs under. Tests
// replace it.
var lookupBrokerUID = func() (uint32, error) {
	u, err := user.Lookup(paths.BrokerUser)
	if err != nil {
		return 0, err
	}
	uid, err := strconv.ParseUint(u.Uid, 10, 32)
	return uint32(uid), err
}

// Client talks to the daemon over the control socket. It holds no key material.
type Client struct {
	socket  string
	broker  bool
	signals []string
	ticket  string
	runID   string
}

// NewClient returns a Client for the socket the lookup selects, or ErrNoDaemon
// when nothing answers there. The system broker's socket is preferred when it
// exists and KEYLATCH_SOCKET does not name another.
func NewClient(lookup llmcontext.Lookup) (*Client, error) {
	return newClient(lookup, llmcontext.Classify(lookup).Signals, lookup(llmcontext.TicketEnv))
}

// NewRawClient is NewClient for a caller that sends no agent signals and no
// ticket of its own. A session ticket verifier uses it: classifying the
// environment to fill in the signals would call the verifier again.
func NewRawClient(lookup llmcontext.Lookup) (*Client, error) {
	return newClient(lookup, nil, "")
}

func newClient(lookup llmcontext.Lookup, signals []string, ticket string) (*Client, error) {
	c := &Client{
		socket:  paths.ControlSocket(lookup),
		signals: signals,
		ticket:  ticket,
	}
	if lookup("KEYLATCH_SOCKET") == "" {
		if sock := paths.BrokerSocket(lookup); isSocket(sock) {
			c.socket, c.broker = sock, true
		}
	}
	conn, err := c.dial()
	if err != nil {
		if c.broker && errors.Is(err, ErrNoDaemon) {
			return nil, fmt.Errorf("%w (%w)", ErrBrokerUnreachable, err)
		}
		return nil, err
	}
	_ = conn.Close()
	return c, nil
}

// BrokerInstalled reports whether the system broker's socket exists and
// KEYLATCH_SOCKET does not name another.
func BrokerInstalled(lookup llmcontext.Lookup) bool {
	return lookup("KEYLATCH_SOCKET") == "" && isSocket(paths.BrokerSocket(lookup))
}

func isSocket(path string) bool {
	if isPipePath(path) {
		return pipeExists(path)
	}
	info, err := os.Stat(path)
	return err == nil && info.Mode()&os.ModeSocket != 0
}

// Broker reports that the client talks to the system broker.
func (c *Client) Broker() bool { return c.broker }

// trusted reports whether a listener running as uid may be spoken to: this
// user, root (the credentials of a socket-activated listener are the service
// manager's), or, for the system broker, its own account.
func (c *Client) trusted(uid uint32) bool {
	if uid == uint32(os.Getuid()) || uid == 0 { //nolint:gosec // G115: uid is non-negative
		return true
	}
	if !c.broker {
		return false
	}
	broker, err := lookupBrokerUID()
	return err == nil && uid == broker
}

// dial connects and checks who runs the listener, so a socket planted by
// another account is never trusted. The Windows broker listens on a named pipe.
func (c *Client) dial() (Conn, error) {
	if isPipePath(c.socket) {
		return c.dialPipe()
	}
	conn, err := c.dialUnix()
	if err != nil {
		return nil, err
	}
	return conn, nil
}

func (c *Client) dialUnix() (*net.UnixConn, error) {
	conn, err := net.DialTimeout("unix", c.socket, 2*time.Second)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrNoDaemon, err)
	}
	uc := conn.(*net.UnixConn)
	peer, err := peerOf(uc)
	if err != nil || !c.trusted(peer.UID) {
		_ = conn.Close()
		return nil, errors.New("control: refusing a socket owned by another user")
	}
	return uc, nil
}

// Call sends one broker request and returns the daemon's reply. The client's
// agent signals and ticket ride along; they can only make the daemon stricter.
func (c *Client) Call(req brokerapi.Request) (brokerapi.Response, error) {
	return c.CallContext(context.Background(), req)
}

// CallContext closes the request connection when its caller stops waiting.
func (c *Client) CallContext(ctx context.Context, req brokerapi.Request) (brokerapi.Response, error) {
	if err := ctx.Err(); err != nil {
		return brokerapi.Response{}, err
	}
	if req.Signals == nil {
		req.Signals = c.signals
	}
	if req.Ticket == "" {
		req.Ticket = c.ticket
	}
	req.Proto, req.ClientVersion = brokerapi.ProtocolVersion, version.Version
	conn, err := c.dial()
	if err != nil {
		return brokerapi.Response{}, err
	}
	defer func() { _ = conn.Close() }()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	if err := writeFrame(conn, req); err != nil {
		if ctx.Err() != nil {
			return brokerapi.Response{}, ctx.Err()
		}
		return brokerapi.Response{}, err
	}
	var resp brokerapi.Response
	if err := readFrame(bufio.NewReader(conn), &resp, maxResponse); err != nil {
		if ctx.Err() != nil {
			return brokerapi.Response{}, ctx.Err()
		}
		return brokerapi.Response{}, err
	}
	if err := c.skewErr(resp.Code, resp.Error, resp.Skew); err != nil {
		return resp, err
	}
	return resp, nil
}

func (c *Client) stamp(req Request) Request {
	stampVersion(&req)
	req.Signals, req.Ticket = c.signals, c.ticket
	if req.RunID == "" {
		req.RunID = c.runID
	}
	return req
}

func (c *Client) roundTrip(req Request) (Response, error) {
	return c.roundTripContext(context.Background(), req)
}

// roundTripContext closes the connection when ctx ends, so a daemon that does
// not answer cannot block the caller past it.
func (c *Client) roundTripContext(ctx context.Context, req Request) (Response, error) {
	if err := ctx.Err(); err != nil {
		return Response{}, err
	}
	conn, err := c.dial()
	if err != nil {
		return Response{}, err
	}
	defer func() { _ = conn.Close() }()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	if err := writeFrame(conn, c.stamp(req)); err != nil {
		return Response{}, err
	}
	var resp Response
	if err := readFrame(bufio.NewReader(conn), &resp, maxResponse); err != nil {
		return Response{}, err
	}
	if err := c.checkReply(resp); err != nil {
		return resp, err
	}
	return resp, nil
}

// Ping makes one round trip to the daemon. Any reply, a version refusal
// included, shows that a daemon is serving; only a connection that fails or
// gets no reply is an error. A socket that is bound but not yet served, or
// whose daemon died after binding, does not answer.
func (c *Client) Ping() error {
	conn, err := c.dial()
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(pingTimeout))
	if err := writeFrame(conn, c.stamp(Request{Op: pingOp})); err != nil {
		return err
	}
	var resp Response
	return readFrame(bufio.NewReader(conn), &resp, maxResponse)
}

// pingTimeout bounds the wait for a daemon's reply to Ping.
const pingTimeout = 3 * time.Second

// RunSession asks the daemon for a scoped session.
func (c *Client) RunSession(rr RunRequest) (Response, error) {
	return c.roundTrip(Request{Op: OpRunSession, Run: &rr})
}

// SetRun ties the traffic this client relays to a decided run.
func (c *Client) SetRun(id string) { c.runID = id }

// ReportExit tells the daemon how the run set with SetRun ended.
func (c *Client) ReportExit(code int) error {
	if c.runID == "" {
		return nil
	}
	_, err := c.roundTrip(Request{Op: OpRunExit, Exit: code})
	return err
}

// EndSession revokes a placeholder session.
func (c *Client) EndSession(id string) error {
	_, err := c.roundTrip(Request{Op: OpEndSession, Proxy: id})
	return err
}

// ErrSessionEnded is returned by RenewSession for a session the daemon no
// longer has: it ended, was suspended or ran past its lease.
var ErrSessionEnded = errors.New("control: the session has ended")

// renewTimeout bounds one renewal round trip, so a daemon that stops answering
// cannot hold up the renewals after it.
func renewTimeout(every time.Duration) time.Duration {
	return min(max(every/2, time.Second), 30*time.Second)
}

// RenewSession extends the lease of a placeholder or adapter session and tells
// the daemon the run set with SetRun is alive. The lease key comes from the
// session response; the session id alone cannot renew.
func (c *Client) RenewSession(id, leaseKey string) error {
	return c.renewSession(context.Background(), id, leaseKey)
}

func (c *Client) renewSession(ctx context.Context, id, leaseKey string) error {
	resp, err := c.roundTripContext(ctx, Request{Op: OpRenewSession, Proxy: id, LeaseKey: leaseKey})
	if err != nil {
		return err
	}
	switch {
	case resp.OK:
		return nil
	case resp.Code == CodeNotFound:
		return ErrSessionEnded
	}
	return fmt.Errorf("control: renew session: %s", resp.Error)
}

// KeepLeased renews the session every third of its lease until stop is called,
// so a child that outlives one lease keeps its session. A failed renewal does
// not end the child: transient errors are retried at the next tick, and
// lost is called once, when the daemon reports that the session is gone. A
// zero lease renews nothing. Each renewal gives up after a fraction of the
// interval, and stop abandons one in flight.
func (c *Client) KeepLeased(id, leaseKey string, lease time.Duration, lost func()) (stop func()) {
	return keepLeased(func(ctx context.Context) error { return c.renewSession(ctx, id, leaseKey) }, lease, lost)
}

func keepLeased(renew func(context.Context) error, lease time.Duration, lost func()) (stop func()) {
	every := lease / 3
	if every <= 0 {
		return func() {}
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		t := time.NewTicker(every)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
			}
			rctx, rcancel := context.WithTimeout(ctx, renewTimeout(every))
			err := renew(rctx)
			rcancel()
			if ctx.Err() != nil {
				return
			}
			if errors.Is(err, ErrSessionEnded) {
				if lost != nil {
					lost()
				}
				return
			}
		}
	}()
	var once sync.Once
	return func() {
		once.Do(cancel)
		select {
		case <-done:
		case <-time.After(2 * time.Second):
		}
	}
}

// Credential asks the daemon for the placeholder a git credential helper
// returns for a host. A nil result means the daemon has none to offer.
func (c *Client) Credential(session string, req CredentialRequest) (*Credential, error) {
	resp, err := c.roundTrip(Request{Op: OpCredential, Proxy: session, Credential: &req})
	if err != nil {
		return nil, err
	}
	return resp.Credential, nil
}

// Socket is the control socket path the client talks to.
func (c *Client) Socket() string { return c.socket }

// Forward listens on a loopback port in the caller's own network namespace and
// relays each connection to the gateway through the daemon. The returned
// address is where a sandboxed child reaches the gateway.
func (c *Client) Forward() (addr string, stop func(), err error) {
	return c.forward(Request{Op: OpGateway}, "")
}

// ForwardProxy is Forward for a placeholder session: each connection becomes a
// client connection of the session's proxy.
func (c *Client) ForwardProxy(id string) (addr string, stop func(), err error) {
	return c.forward(Request{Op: OpProxy, Proxy: id}, "")
}

// ProxyUser is the user name of the credentials a run's HTTP proxy asks for.
const ProxyUser = "keylatch"

// ForwardHTTPProxy is ForwardProxy for a session the child reaches through
// HTTPS_PROXY. The listener serves a connection only when its first request
// carries the returned credentials as Proxy-Authorization, so another process
// that finds the loopback port cannot ride the session. The credentials are
// random per call; put them in the proxy URL the child receives and nowhere
// else.
func (c *Client) ForwardHTTPProxy(id string) (addr, userinfo string, stop func(), err error) {
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", "", nil, fmt.Errorf("control: forwarder: %w", err)
	}
	nonce := hex.EncodeToString(raw[:])
	addr, stop, err = c.forward(Request{Op: OpProxy, Proxy: id}, nonce)
	if err != nil {
		return "", "", nil, err
	}
	return addr, ProxyUser + ":" + nonce, stop, nil
}

const maxProxyHead = 16 << 10

// authorizeProxy reads the first request head from a proxy client and checks
// its Proxy-Authorization against nonce. It returns the head without that
// header and whatever followed it, to forward to the daemon, or answers 407
// and reports false.
func authorizeProxy(local net.Conn, nonce string) ([]byte, bool) {
	_ = local.SetReadDeadline(time.Now().Add(10 * time.Second))
	defer func() { _ = local.SetReadDeadline(time.Time{}) }()
	r := bufio.NewReaderSize(local, maxProxyHead)
	want := "Basic " + base64.StdEncoding.EncodeToString([]byte(ProxyUser+":"+nonce))
	var head []byte
	authorized := false
	for {
		line, err := r.ReadString('\n')
		if err != nil || len(head)+len(line) > maxProxyHead {
			break
		}
		if name, value, ok := strings.Cut(line, ":"); ok && strings.EqualFold(strings.TrimSpace(name), "Proxy-Authorization") {
			authorized = subtle.ConstantTimeCompare([]byte(strings.TrimSpace(value)), []byte(want)) == 1
			continue
		}
		head = append(head, line...)
		if line == "\r\n" || line == "\n" {
			if authorized {
				rest, _ := r.Peek(r.Buffered())
				return append(head, rest...), true
			}
			break
		}
	}
	_, _ = io.WriteString(local, "HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"keylatch\"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
	return nil, false
}

func (c *Client) forward(req Request, nonce string) (addr string, stop func(), err error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return "", nil, fmt.Errorf("control: forwarder: %w", err)
	}
	var (
		mu     sync.Mutex
		open   = map[net.Conn]struct{}{}
		closed bool
		wg     sync.WaitGroup
	)
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			if closed {
				mu.Unlock()
				_ = conn.Close()
				return
			}
			open[conn] = struct{}{}
			wg.Add(1)
			mu.Unlock()
			go func() {
				defer wg.Done()
				defer func() {
					mu.Lock()
					delete(open, conn)
					mu.Unlock()
					_ = conn.Close()
				}()
				var first []byte
				if nonce != "" {
					var ok bool
					if first, ok = authorizeProxy(conn, nonce); !ok {
						return
					}
				}
				c.relay(conn, req, first)
			}()
		}
	}()
	return ln.Addr().String(), func() {
		_ = ln.Close()
		mu.Lock()
		closed = true
		for conn := range open {
			_ = conn.Close()
		}
		mu.Unlock()
		wg.Wait()
	}, nil
}

func (c *Client) relay(local net.Conn, req Request, first []byte) {
	up, err := c.dial()
	if err != nil {
		return
	}
	defer func() { _ = up.Close() }()
	if err := writeFrame(up, c.stamp(req)); err != nil {
		return
	}
	r := bufio.NewReader(up)
	var ack Response
	if err := readFrame(r, &ack, maxFrame); err != nil {
		return
	}
	if err := c.checkReply(ack); err != nil {
		fmt.Fprintln(os.Stderr, "keylatch:", err)
		return
	}
	if !ack.OK {
		return
	}
	if len(first) > 0 {
		if _, err := up.Write(first); err != nil {
			return
		}
	}
	done := make(chan struct{}, 2)
	go func() {
		_, _ = io.Copy(up, local)
		_ = up.CloseWrite()
		done <- struct{}{}
	}()
	go func() {
		_, _ = io.Copy(local, r)
		if tc, ok := local.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
		done <- struct{}{}
	}()
	<-done
	<-done
}
