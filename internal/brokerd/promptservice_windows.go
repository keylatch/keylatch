package brokerd

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"sync"
	"time"

	"golang.org/x/sys/windows"

	"github.com/keylatch/keylatch/internal/winpeer"
	"github.com/keylatch/keylatch/internal/winpipe"
	"github.com/keylatch/keylatch/internal/winprompt"
)

const (
	// promptIdle is how long the helper waits for the next request before it
	// stops itself.
	promptIdle = 45 * time.Second

	systemSID = "S-1-5-18"
)

// ServePromptHelper runs the helper until ctx ends or it has been idle: it
// answers prompt and process requests from the keylatch broker service on the
// pipe its start arguments name. Each connection is served on its own, so a
// prompt that waits for the person does not hold up the description of a
// process.
func ServePromptHelper(ctx context.Context, args []string) error {
	self, err := os.Executable()
	if err != nil {
		return err
	}
	want := ServiceSID(WindowsServiceName)
	// The service control manager passes the service's name, then the start
	// arguments: the pipe's name is the only one.
	if len(args) != 2 {
		return errors.New("brokerd: the helper was not started with a pipe name")
	}
	pipe, err := promptPipeFrom(args[1])
	if err != nil {
		return err
	}
	ln, err := winpipe.Listen(pipe, PromptPipeSDDL(want))
	if err != nil {
		return fmt.Errorf("brokerd: listen on the helper's pipe: %w", err)
	}
	defer func() { _ = ln.Close() }()
	asker := &winprompt.Helper{Sys: winprompt.WinSystem{Exe: self}}
	go func() {
		<-ctx.Done()
		_ = ln.Close()
	}()

	type accepted struct {
		c   *winpipe.Conn
		err error
	}
	var wg sync.WaitGroup
	defer wg.Wait()
	// stopped ends the reports of finished connections once the loop no
	// longer reads them; it is closed before the wait above.
	stopped := make(chan struct{})
	defer close(stopped)
	// The helper is idle once no connection is open and none has been for
	// promptIdle: a prompt the person leaves open keeps it serving.
	finished := make(chan struct{})
	open := 0
	next := make(chan accepted, 1)
	accept := func() {
		go func() {
			c, err := ln.Accept()
			next <- accepted{c, err}
		}()
	}
	accept()
	idle := time.NewTimer(promptIdle)
	defer idle.Stop()
	for {
		select {
		case a := <-next:
			if a.err != nil {
				if ctx.Err() != nil {
					return nil
				}
				return a.err
			}
			c := a.c
			open++
			idle.Stop()
			wg.Add(1)
			go func() {
				defer wg.Done()
				defer func() {
					select {
					case finished <- struct{}{}:
					case <-stopped:
					}
				}()
				servePromptConn(ctx, c, c.ClientSID, want, asker, describeProcess)
			}()
			accept()
		case <-finished:
			open--
			if open == 0 {
				idle.Reset(promptIdle)
			}
		case <-idle.C:
			if open == 0 {
				return nil
			}
		case <-ctx.Done():
			return nil
		}
	}
}

// newPromptClient returns the service's way to the helper: it connects to the
// pipe it last started the helper on, only after confirming that the system
// owns it, and otherwise starts the helper on a new pipe.
func newPromptClient() *PromptClient {
	return &PromptClient{Dial: thePromptPipe.dial, Start: thePromptPipe.start}
}

// promptPipe is the pipe the service last started the helper on. Every
// request of the service goes through the one helper, so there is one.
type promptPipe struct {
	mu   sync.Mutex
	name string
}

var thePromptPipe = &promptPipe{}

func (p *promptPipe) current() string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.name
}

func (p *promptPipe) dial(context.Context) (net.Conn, error) {
	name := p.current()
	if name == "" {
		return nil, errors.New("the helper has not been started")
	}
	return dialPromptHelper(name)
}

// start starts the helper on a new pipe, unless another request did since
// this one found no helper. A helper that runs on a pipe the service does
// not know, as after the service restarted, is stopped and started again.
func (p *promptPipe) start(ctx context.Context) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.name != "" {
		if conn, err := dialPromptHelper(p.name); err == nil {
			_ = conn.Close()
			return nil
		}
	}
	token, err := newPromptPipeToken()
	if err != nil {
		return err
	}
	name, err := promptPipeFrom(token)
	if err != nil {
		return err
	}
	if err := startPromptHelper(ctx, token); err != nil {
		return err
	}
	p.name = name
	return nil
}

// describeProcess is the helper's description of a process, which it may open
// as the system.
func describeProcess(pid uint32, created uint64) (ProcessIdentity, error) {
	d, err := winpeer.Describe(pid, created)
	if err != nil {
		return ProcessIdentity{}, err
	}
	return ProcessIdentity{SID: d.SID, Groups: d.Groups, Session: d.Session, PPID: d.PPID, Created: d.Created, Exe: d.Exe}, nil
}

// dialPromptHelper connects to the helper's pipe and accepts it only when the
// system owns it. The keylatch service may not open a system process to ask
// who serves the pipe; the owner the helper sets is the system's, which no
// account but an administrator could set for a pipe of its own.
func dialPromptHelper(pipe string) (net.Conn, error) {
	conn, err := winpipe.Dial(pipe, 2*time.Second)
	if err != nil {
		return nil, err
	}
	owner, err := conn.OwnerSID()
	if err == nil && owner != systemSID {
		err = fmt.Errorf("the pipe is owned by %s, not by the system", owner)
	}
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	return conn, nil
}

// startPromptHelper starts the helper on the pipe token names, with only the
// rights the keylatch service has on it: connect to the manager, and start,
// stop and query that one service. A helper already running serves a pipe
// whose name the service no longer has; it is stopped first.
func startPromptHelper(ctx context.Context, token string) error {
	scm, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT)
	if err != nil {
		return err
	}
	defer func() { _ = windows.CloseServiceHandle(scm) }()
	name, err := windows.UTF16PtrFromString(WindowsPromptServiceName)
	if err != nil {
		return err
	}
	h, err := windows.OpenService(scm, name, windows.SERVICE_START|windows.SERVICE_STOP|windows.SERVICE_QUERY_STATUS)
	if err != nil {
		return err
	}
	defer func() { _ = windows.CloseServiceHandle(h) }()
	arg, err := windows.UTF16PtrFromString(token)
	if err != nil {
		return err
	}
	err = windows.StartService(h, 1, &arg)
	if !errors.Is(err, windows.ERROR_SERVICE_ALREADY_RUNNING) {
		return err
	}
	if err := stopPromptHelper(ctx, h); err != nil {
		return err
	}
	return windows.StartService(h, 1, &arg)
}

// stopPromptHelper asks the helper to stop and waits until it has.
func stopPromptHelper(ctx context.Context, h windows.Handle) error {
	var st windows.SERVICE_STATUS
	err := windows.ControlService(h, windows.SERVICE_CONTROL_STOP, &st)
	if err != nil && !errors.Is(err, windows.ERROR_SERVICE_NOT_ACTIVE) && !errors.Is(err, windows.ERROR_SERVICE_CANNOT_ACCEPT_CTRL) {
		return fmt.Errorf("stop the helper: %w", err)
	}
	for {
		if err := windows.QueryServiceStatus(h, &st); err != nil {
			return err
		}
		if st.CurrentState == windows.SERVICE_STOPPED {
			return nil
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("the helper did not stop: %w", ctx.Err())
		case <-time.After(100 * time.Millisecond):
		}
	}
}
