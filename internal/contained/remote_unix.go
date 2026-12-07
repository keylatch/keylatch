//go:build darwin || linux

package contained

import (
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"sync"
	"syscall"
	"time"

	"github.com/keylatch/keylatch/internal/redactor"
)

// Remote starts sandboxes through the sandbox helper instead of in the calling
// process. The caller holds the keys and the egress proxy and cannot start a
// sandbox as the user itself; the helper, another account, does and holds
// nothing of the caller's. The run's streams reach the helper as descriptors,
// never as paths, its egress never as a path to the broker's socket, and the
// run lasts as long as the connection.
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

// egressLink is how a run's connections reach the broker's egress proxy, which
// each platform does its own way.
type egressLink struct {
	// files are the descriptors that go to the helper with the run's streams.
	files []*os.File
	// open serves the run's egress once it has started and returns what ends
	// that service when the run ends.
	open func() (end func(), err error)
	// abandon releases what a run that did not start holds.
	abandon func()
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
	wire := spec
	wire.RootDir, wire.EgressDir, wire.ProxyListener, wire.Caller = "", "", nil, nil
	// Validate gave the sandbox its default home; the helper gives it again and
	// takes no home from a request.
	if wire.Home == DefaultHome {
		wire.Home = ""
	}

	streams, err := openStreams(spec.TTY)
	if err != nil {
		return nil, err
	}
	link, err := newEgressLink(spec)
	if err != nil {
		streams.closeParent()
		closeAll(streams.childEnds()...)
		return nil, err
	}
	release := func() {
		closeAll(streams.childEnds()...)
		closeAll(link.files...)
	}
	abandon := func(err error) (Child, error) {
		streams.closeParent()
		link.abandon()
		return nil, err
	}
	conn, err := r.dial()
	if err != nil {
		release()
		return abandon(err)
	}
	fds := []int{int(streams.childIn.Fd()), int(streams.childOut.Fd()), int(streams.childErr.Fd())} //nolint:gosec // G115: descriptors fit in int
	for _, f := range link.files {
		fds = append(fds, int(f.Fd())) //nolint:gosec // G115: descriptors fit in int
	}
	fds = append(fds, int(callerFile.Fd())) //nolint:gosec // G115: descriptors fit in int
	err = sendStart(conn, helperRequest{V: helperVersion, Op: opStart, Spec: &wire}, fds)
	release()
	if err != nil {
		_ = conn.Close()
		return abandon(err)
	}
	_ = conn.SetReadDeadline(time.Now().Add(helperStartTimeout))
	var ev helperEvent
	if err := readFrame(conn, &ev, maxFrame); err != nil || !ev.Started {
		_ = conn.Close()
		switch {
		case err == nil:
			err = fmt.Errorf("contained: start the sandbox: %s", ev.Error)
		case errors.Is(err, io.EOF), errors.Is(err, syscall.ECONNRESET):
			err = fmt.Errorf("contained: the sandbox helper closed the connection without an answer: %s", helperLogHint)
		default:
			err = fmt.Errorf("contained: start the sandbox: %w", err)
		}
		return abandon(err)
	}
	_ = conn.SetReadDeadline(time.Time{})

	end, err := link.open()
	if err != nil {
		_ = conn.Close()
		return abandon(err)
	}
	c := &remoteChild{conn: conn, streams: streams, end: end, done: make(chan struct{})}
	go c.watch()
	return c, nil
}

// remoteChild is a run the helper holds.
type remoteChild struct {
	conn    *net.UnixConn
	streams *streamSet
	// end stops serving the run's egress.
	end func()

	wmu    sync.Mutex
	killed bool
	done   chan struct{}
	exit   int
	err    error
	// scan is the report of the scan of the project, kept for LeakScan.
	scan *redactor.LeadReport
}

// watch waits for the helper to report the run's end.
func (c *remoteChild) watch() {
	defer close(c.done)
	defer c.end()
	var ev helperEvent
	var err error
	for {
		ev = helperEvent{}
		if err = readFrame(c.conn, &ev, maxEventFrame); err != nil || ev.Scan == nil {
			break
		}
		c.scan = ev.Scan
	}
	_ = c.conn.Close()
	c.wmu.Lock()
	killed := c.killed
	c.wmu.Unlock()
	switch {
	case err == nil && ev.Exit != nil:
		// A run that ended by itself reports its own status, even if the caller
		// ended it a moment later.
		c.exit = *ev.Exit
	case killed:
		c.exit = 128 + int(syscall.SIGKILL)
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

// LeakScan is the report of the scan the process acting as the caller made.
func (c *remoteChild) LeakScan() *redactor.LeadReport {
	<-c.done
	return c.scan
}

func (c *remoteChild) Wait() (int, error) {
	<-c.done
	return c.exit, c.err
}
