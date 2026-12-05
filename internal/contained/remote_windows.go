//nolint:gosec // G103, G115: handle values are Win32 arguments.
package contained

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"sync"
	"time"

	"golang.org/x/sys/windows"

	"github.com/keylatch/keylatch/internal/redactor"
)

// Remote starts sandboxes through the sandbox helper instead of with the
// calling process's own token. The caller holds the keys, the egress proxy and
// the forwarder; the helper, the system, starts the AppContainer as the user the
// run is for and holds none of the caller's keys. The run's streams reach it as
// handles of the caller's own pipes, the run lasts as long as the connection,
// and the caller prepares the run's private directories, which only it and the
// user's sandbox may open.
type Remote struct {
	// Connect opens a connection to the helper, starting the helper first when
	// it is not running.
	Connect func(ctx context.Context) (net.Conn, error)
}

// pipeCaller is the connection of the user a run is for, as the broker holds it:
// a named pipe connection, perhaps wrapped to replay what was read from it.
type pipeCaller interface {
	net.Conn
	// Handle is the pipe's handle in this process.
	Handle() windows.Handle
	// Accepted is when the pipe connected, as a FILETIME count.
	Accepted() uint64
	// ClientSID is the account of the process that connected.
	ClientSID() (string, error)
}

// helperStartTimeout bounds how long the helper may take to start a run.
const helperStartTimeout = 30 * time.Second

// ListenProxy opens the forwarder's listener on a free loopback port, so runs
// do not share one.
func (*Remote) ListenProxy() (net.Listener, error) { return net.Listen("tcp", "127.0.0.1:0") }

// Start launches spec through the helper.
func (r *Remote) Start(spec Spec) (Child, error) {
	if err := spec.Validate(); err != nil {
		return nil, err
	}
	if spec.TTY != nil {
		return nil, errors.New("contained: terminal runs are not supported on Windows")
	}
	caller, ok := spec.Caller.(pipeCaller)
	if !ok {
		return nil, errors.New("contained: a run through the sandbox helper needs the connection of the user it is for")
	}
	user, err := caller.ClientSID()
	if err != nil {
		return nil, fmt.Errorf("contained: read who the run is for: %w", err)
	}
	userSID, err := windows.StringToSid(user)
	if err != nil {
		return nil, err
	}
	home, tmp := hostDirs(spec)
	for _, d := range []string{home, tmp} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			return nil, err
		}
	}
	if err := writeHoney(home, spec.Honey); err != nil {
		return nil, err
	}
	name, err := newContainerName(spec.RootDir)
	if err != nil {
		return nil, err
	}
	// The sandbox and the user are the only accounts that open the private
	// directories; the helper never touches the broker's files.
	acSID, err := deriveAppContainerSID(name)
	if err != nil {
		return nil, fmt.Errorf("contained: derive the AppContainer's SID: %w", err)
	}
	for _, d := range []string{home, tmp} {
		for _, sid := range []*windows.SID{acSID, userSID} {
			if err := changeAccess(d, sid, true, windows.GRANT_ACCESS); err != nil {
				return nil, fmt.Errorf("contained: grant access to %s: %w", d, err)
			}
		}
	}
	systemRoot := os.Getenv("SystemRoot")
	if systemRoot == "" {
		systemRoot = `C:\Windows`
	}
	env := windowsEnv(hostEnv(spec), home, tmp, systemRoot)

	l, err := proxyListener(spec)
	if err != nil {
		return nil, err
	}
	egress := filepath.Join(spec.EgressDir, EgressSocket)
	dial := func() (net.Conn, error) { return net.Dial("unix", egress) }
	if spec.ProxyToken != "" {
		go ForwardAuthenticated(l, dial, spec.ProxyToken)
	} else {
		go Forward(l, dial)
	}
	cleanup := func() {
		_ = l.Close()
		_ = os.RemoveAll(home)
		_ = os.RemoveAll(tmp)
	}
	c, err := r.begin(spec, caller, user, name, env)
	if err != nil {
		cleanup()
		return nil, err
	}
	c.cleanup = cleanup
	go c.watch()
	return c, nil
}

// begin asks the helper to start the run and waits for its answer.
func (r *Remote) begin(spec Spec, caller pipeCaller, user, name string, env []string) (*remoteChild, error) {
	parent, childEnds, err := childPipes()
	if err != nil {
		return nil, err
	}
	defer func() {
		for _, h := range childEnds {
			_ = windows.CloseHandle(h)
		}
	}()
	c := &remoteChild{stdin: parent[0], stdout: parent[1], stderr: parent[2], done: make(chan struct{})}
	ctx, cancel := context.WithTimeout(context.Background(), helperStartTimeout)
	defer cancel()
	conn, err := r.Connect(ctx)
	if err != nil {
		closeAll(parent[:]...)
		return nil, fmt.Errorf("contained: the sandbox helper is not reachable: %w", err)
	}
	fail := func(err error) (*remoteChild, error) {
		_ = conn.Close()
		closeAll(parent[:]...)
		return nil, err
	}
	wire := spec
	wire.Env, wire.RootDir, wire.EgressDir, wire.Home, wire.Honey = env, "", "", "", nil
	wire.ProxyListener, wire.Caller, wire.ProxyToken = nil, nil, ""
	req := sandboxRequest{
		V: sandboxVersion, Spec: wire, User: user, Container: name,
		Stdin: uint64(childEnds[0]), Stdout: uint64(childEnds[1]), Stderr: uint64(childEnds[2]),
		Caller: uint64(caller.Handle()), Accepted: caller.Accepted(),
	}
	if err := writeSandboxFrame(conn, req); err != nil {
		return fail(fmt.Errorf("contained: ask the sandbox helper: %w", err))
	}
	c.reader = newSandboxReader(conn)
	_ = conn.SetReadDeadline(time.Now().Add(helperStartTimeout))
	var ev sandboxEvent
	switch err := readSandboxFrame(c.reader, &ev); {
	case err != nil && (errors.Is(err, io.EOF) || errors.Is(err, io.ErrClosedPipe)):
		return fail(errors.New("contained: the sandbox helper closed the connection without an answer"))
	case err != nil:
		return fail(fmt.Errorf("contained: start the sandbox: %w", err))
	case !ev.Started:
		return fail(fmt.Errorf("contained: start the sandbox: %s", ev.Error))
	}
	_ = conn.SetReadDeadline(time.Time{})
	c.conn = conn
	return c, nil
}

// remoteChild is a run the helper holds.
type remoteChild struct {
	conn   net.Conn
	reader *bufio.Reader

	stdin, stdout, stderr *os.File

	wmu     sync.Mutex
	killed  bool
	done    chan struct{}
	exit    int
	err     error
	cleanup func()
	// scan is the report of the scan of the project, kept for LeakScan.
	scan *redactor.LeadReport
}

// watch waits for the helper to report the run's end.
func (c *remoteChild) watch() {
	defer close(c.done)
	var ev sandboxEvent
	var err error
	for {
		ev = sandboxEvent{}
		if err = readSandboxFrame(c.reader, &ev); err != nil || ev.Scan == nil {
			break
		}
		c.scan = ev.Scan
	}
	_ = c.conn.Close()
	c.wmu.Lock()
	killed := c.killed
	c.wmu.Unlock()
	switch {
	case killed:
		c.exit = 128 + 9
	case err == nil && ev.Exit != nil:
		c.exit = *ev.Exit
	case err == nil:
		c.err = errors.New(ev.Error)
	default:
		c.err = fmt.Errorf("contained: the sandbox helper's connection ended: %w", err)
	}
	c.cleanup()
}

// LeakScan is the report of the scan the helper made as the caller.
func (c *remoteChild) LeakScan() *redactor.LeadReport {
	<-c.done
	return c.scan
}

func (c *remoteChild) Stdin() io.WriteCloser { return c.stdin }
func (c *remoteChild) Stdout() io.Reader     { return c.stdout }
func (c *remoteChild) Stderr() io.Reader     { return c.stderr }

func (*remoteChild) Resize(uint16, uint16) error {
	return errors.New("contained: the run has no terminal")
}

func (c *remoteChild) Signal(sig int) error {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	return writeSandboxFrame(c.conn, sandboxControl{Signal: sig})
}

// Kill ends the run by closing the connection, which is what the helper ends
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
