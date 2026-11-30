package brokerd

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"time"

	"golang.org/x/sys/windows"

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
// answers prompt requests from the keylatch broker service on PromptPipe.
func ServePromptHelper(ctx context.Context) error {
	self, err := os.Executable()
	if err != nil {
		return err
	}
	want := ServiceSID(WindowsServiceName)
	ln, err := winpipe.Listen(PromptPipe, PromptPipeSDDL(want))
	if err != nil {
		return fmt.Errorf("brokerd: listen on %s: %w", PromptPipe, err)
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
	for {
		next := make(chan accepted, 1)
		go func() {
			c, err := ln.Accept()
			next <- accepted{c, err}
		}()
		select {
		case a := <-next:
			if a.err != nil {
				if ctx.Err() != nil {
					return nil
				}
				return a.err
			}
			c := a.c
			servePromptConn(ctx, c, c.ClientSID, want, asker)
		case <-time.After(promptIdle):
			return nil
		case <-ctx.Done():
			return nil
		}
	}
}

// newPromptClient returns the service's way to the helper: it connects to the
// pipe only after confirming that a system process owns it, and starts the
// helper through the service control manager.
func newPromptClient() *PromptClient {
	return &PromptClient{Dial: dialPromptHelper, Start: startPromptHelper}
}

// processSID returns the SID of the account a process runs as.
func processSID(pid uint32) (string, error) {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return "", err
	}
	defer func() { _ = windows.CloseHandle(h) }()
	var tok windows.Token
	if err := windows.OpenProcessToken(h, windows.TOKEN_QUERY, &tok); err != nil {
		return "", err
	}
	defer func() { _ = tok.Close() }()
	u, err := tok.GetTokenUser()
	if err != nil {
		return "", err
	}
	return u.User.Sid.String(), nil
}

func dialPromptHelper(ctx context.Context) (net.Conn, error) {
	conn, err := winpipe.Dial(PromptPipe, 2*time.Second)
	if err != nil {
		return nil, err
	}
	pid, err := conn.ServerProcess()
	if err == nil {
		var sid string
		if sid, err = processSID(pid); err == nil && sid != systemSID {
			err = fmt.Errorf("the pipe is served by %s, not by the system", sid)
		}
	}
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	return conn, nil
}

// startPromptHelper starts the helper with only the rights the keylatch
// service has on it: connect to the manager and start that one service.
func startPromptHelper(context.Context) error {
	scm, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT)
	if err != nil {
		return err
	}
	defer func() { _ = windows.CloseServiceHandle(scm) }()
	name, err := windows.UTF16PtrFromString(WindowsPromptServiceName)
	if err != nil {
		return err
	}
	h, err := windows.OpenService(scm, name, windows.SERVICE_START)
	if err != nil {
		return err
	}
	defer func() { _ = windows.CloseServiceHandle(h) }()
	if err := windows.StartService(h, 0, nil); err != nil && !errors.Is(err, windows.ERROR_SERVICE_ALREADY_RUNNING) {
		return err
	}
	return nil
}
