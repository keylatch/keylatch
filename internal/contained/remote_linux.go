package contained

import (
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// Remote starts sandboxes through the sandbox helper instead of in the calling
// process. The caller holds the keys and the egress proxy and cannot build
// namespaces itself; the helper, another account, builds them and holds nothing
// of the caller's. The run's streams and its egress reach the helper as
// descriptors, never as paths, and the run lasts as long as the connection.
type Remote struct {
	// Socket is the helper's socket.
	Socket string
}

// helperStartTimeout bounds how long the helper may take to start a run.
const helperStartTimeout = 30 * time.Second

func (r *Remote) dial() (*net.UnixConn, error) {
	conn, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: r.Socket, Net: "unix"})
	if err != nil {
		return nil, helperMissing(r.Socket, err)
	}
	return conn, nil
}

// helperMissing says what to do about a helper that is not there.
func helperMissing(socket string, err error) error {
	if errors.Is(err, os.ErrNotExist) || errors.Is(err, syscall.ECONNREFUSED) {
		return fmt.Errorf("contained: the sandbox helper is not running (%s): run `sudo keylatch setup broker`", socket)
	}
	return fmt.Errorf("contained: the sandbox helper at %s is not reachable: %w", socket, err)
}

// Start launches spec through the helper.
func (r *Remote) Start(spec Spec) (Child, error) {
	if err := spec.Validate(); err != nil {
		return nil, err
	}
	caller, ok := spec.Caller.(*net.UnixConn)
	if !ok {
		return nil, errors.New("contained: a run through the sandbox helper needs the connection of the user it is for")
	}
	callerFile, err := caller.File()
	if err != nil {
		return nil, err
	}
	defer func() { _ = callerFile.Close() }()
	egress := filepath.Join(spec.EgressDir, EgressSocket)
	wire := spec
	wire.RootDir, wire.EgressDir, wire.ProxyListener, wire.Caller = "", "", nil, nil

	streams, err := openStreams(spec.TTY)
	if err != nil {
		return nil, err
	}
	pair, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		streams.closeParent()
		closeAll(streams.childEnds()...)
		return nil, err
	}
	local, remote := os.NewFile(uintptr(pair[0]), "egress-factory"), os.NewFile(uintptr(pair[1]), "egress-factory")
	release := func() {
		closeAll(streams.childEnds()...)
		_ = remote.Close()
	}
	fail := func(err error) (Child, error) {
		streams.closeParent()
		_ = local.Close()
		release()
		return nil, err
	}
	conn, err := r.dial()
	if err != nil {
		return fail(err)
	}
	fds := []int{int(streams.childIn.Fd()), int(streams.childOut.Fd()), int(streams.childErr.Fd()), int(remote.Fd()), int(callerFile.Fd())} //nolint:gosec // G115: descriptors fit in int
	err = sendStart(conn, helperRequest{V: helperVersion, Op: opStart, Spec: &wire}, fds)
	release()
	if err != nil {
		_ = conn.Close()
		return abandon(streams, local, err)
	}
	_ = conn.SetReadDeadline(time.Now().Add(helperStartTimeout))
	var ev helperEvent
	if err := readFrame(conn, &ev, maxFrame); err != nil || !ev.Started {
		_ = conn.Close()
		switch {
		case err == nil:
			err = fmt.Errorf("contained: start the sandbox: %s", ev.Error)
		case errors.Is(err, io.EOF), errors.Is(err, syscall.ECONNRESET):
			err = errors.New("contained: the sandbox helper closed the connection without an answer: see `journalctl -u keylatch-sandbox`")
		default:
			err = fmt.Errorf("contained: start the sandbox: %w", err)
		}
		return abandon(streams, local, err)
	}
	_ = conn.SetReadDeadline(time.Time{})

	factory, err := net.FileConn(local)
	_ = local.Close()
	if err != nil {
		_ = conn.Close()
		streams.closeParent()
		return nil, err
	}
	c := &remoteChild{conn: conn, factory: factory.(*net.UnixConn), streams: streams, done: make(chan struct{})}
	go c.serveEgress(egress)
	go c.watch()
	return c, nil
}

// abandon releases what a run that did not start held.
func abandon(streams *streamSet, local *os.File, err error) (Child, error) {
	streams.closeParent()
	_ = local.Close()
	return nil, err
}

// remoteChild is a run the helper holds.
type remoteChild struct {
	conn    *net.UnixConn
	factory *net.UnixConn
	streams *streamSet

	wmu    sync.Mutex
	killed bool
	done   chan struct{}
	exit   int
	err    error
}

// serveEgress answers the sandbox's requests for connections to the egress
// proxy: each is a new connection to the daemon's own egress socket, whose
// caller end goes to the sandbox as a descriptor.
func (c *remoteChild) serveEgress(socket string) {
	var req [1]byte
	for {
		if _, err := c.factory.Read(req[:]); err != nil {
			return
		}
		if req[0] != factoryRequest {
			return
		}
		reply, fds := []byte{factoryRefused}, []int(nil)
		var f *os.File
		if conn, err := net.Dial("unix", socket); err == nil {
			if f, err = conn.(*net.UnixConn).File(); err == nil {
				reply, fds = []byte{factoryOpened}, []int{int(f.Fd())} //nolint:gosec // G115: descriptors fit in int
			}
			_ = conn.Close()
		}
		var oob []byte
		if fds != nil {
			oob = unix.UnixRights(fds...)
		}
		_, _, err := c.factory.WriteMsgUnix(reply, oob, nil)
		if f != nil {
			_ = f.Close()
		}
		if err != nil {
			return
		}
	}
}

// watch waits for the helper to report the run's end.
func (c *remoteChild) watch() {
	defer close(c.done)
	defer func() { _ = c.factory.Close() }()
	var ev helperEvent
	err := readFrame(c.conn, &ev, maxFrame)
	_ = c.conn.Close()
	c.wmu.Lock()
	killed := c.killed
	c.wmu.Unlock()
	switch {
	case killed:
		c.exit = 128 + int(syscall.SIGKILL)
	case err == nil && ev.Exit != nil:
		c.exit = *ev.Exit
	case err == nil:
		c.err = errors.New(ev.Error)
	default:
		c.err = fmt.Errorf("contained: the sandbox helper's connection ended: %w", err)
	}
}

func (c *remoteChild) Stdin() io.WriteCloser { return c.streams.stdin }
func (c *remoteChild) Stdout() io.Reader     { return c.streams.stdout }
func (c *remoteChild) Stderr() io.Reader     { return c.streams.stderr }

func (c *remoteChild) Resize(rows, cols uint16) error {
	if c.streams.master == nil {
		return errors.New("contained: the run has no terminal")
	}
	return setWinsize(c.streams.master, Winsize{Rows: rows, Cols: cols})
}

func (c *remoteChild) Signal(sig int) error {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	return writeFrame(c.conn, helperControl{Signal: sig}, maxFrame)
}

// Kill ends the run by closing the connection, which is what the helper kills
// the sandbox on.
func (c *remoteChild) Kill() {
	c.wmu.Lock()
	c.killed = true
	c.wmu.Unlock()
	_ = c.conn.Close()
}

func (c *remoteChild) Wait() (int, error) {
	<-c.done
	return c.exit, c.err
}
