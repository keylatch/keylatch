//go:build windows

package winprompt

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/keylatch/keylatch/internal/winpipe"
)

// UIArg0 is the name the prompt program runs under: the daemon binary, started
// with this as its first argument, becomes the prompt.
const UIArg0 = "keylatch-prompt-ui"

// systemOnlySDDL lets only SYSTEM open the pipe the prompt program answers on.
const systemOnlySDDL = "D:P(A;;GA;;;SY)"

var (
	wtsapi32                = windows.NewLazySystemDLL("wtsapi32.dll")
	procWTSEnumerateSession = wtsapi32.NewProc("WTSEnumerateSessionsW")
	procWTSFreeMemory       = wtsapi32.NewProc("WTSFreeMemory")
)

// wtsSessionInfo is WTS_SESSION_INFOW.
type wtsSessionInfo struct {
	SessionID uint32
	Name      *uint16
	State     int32
}

const wtsActive = 0

// WinSystem is the real Windows behind System. It runs only in the helper
// service, as LocalSystem.
type WinSystem struct {
	// Exe is the daemon binary, which becomes the prompt program.
	Exe string
}

// SessionUsable implements System.
func (WinSystem) SessionUsable(session uint32) error {
	var info *wtsSessionInfo
	var count uint32
	r, _, err := procWTSEnumerateSession.Call(0, 0, 1, uintptr(unsafe.Pointer(&info)), uintptr(unsafe.Pointer(&count)))
	if r == 0 {
		return fmt.Errorf("list the sessions: %w", err)
	}
	defer func() { _, _, _ = procWTSFreeMemory.Call(uintptr(unsafe.Pointer(info))) }()
	for _, s := range unsafe.Slice(info, count) {
		if s.SessionID == session {
			if s.State != wtsActive {
				return fmt.Errorf("session %d is not active", session)
			}
			return nil
		}
	}
	return fmt.Errorf("there is no session %d", session)
}

type pipeListener struct{ l *winpipe.Listener }

func (p pipeListener) Accept() (net.Conn, error) {
	c, err := p.l.Accept()
	if err != nil {
		return nil, err
	}
	return c, nil
}
func (p pipeListener) Close() error { return p.l.Close() }

// Listen implements System.
func (WinSystem) Listen() (Listener, string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return nil, "", err
	}
	name := `\\.\pipe\keylatch-prompt-` + hex.EncodeToString(b[:])
	l, err := winpipe.ListenMax(name, systemOnlySDDL, 1)
	if err != nil {
		return nil, "", err
	}
	return pipeListener{l}, name, nil
}

type winProcess struct {
	h      windows.Handle
	done   chan struct{}
	waiter chan struct{} // closed when the wait on h has returned
}

// Kill ends the program if it still runs and releases its handle. The helper
// calls it once, when it is done with the prompt.
func (p *winProcess) Kill() error {
	err := windows.TerminateProcess(p.h, 1)
	<-p.waiter
	_ = windows.CloseHandle(p.h)
	if errors.Is(err, windows.ERROR_ACCESS_DENIED) {
		return nil // already exited
	}
	return err
}

func (p *winProcess) Done() <-chan struct{} { return p.done }

// Launch implements System. It copies the helper's own SYSTEM token, moves the
// copy into the requester's session, and starts the prompt program with it on
// the given desktop.
func (s WinSystem) Launch(session uint32, desktop, pipe string) (Process, error) {
	var self windows.Token
	const access = windows.TOKEN_DUPLICATE | windows.TOKEN_QUERY | windows.TOKEN_ASSIGN_PRIMARY | windows.TOKEN_ADJUST_DEFAULT | windows.TOKEN_ADJUST_SESSIONID
	if err := windows.OpenProcessToken(windows.CurrentProcess(), access, &self); err != nil {
		return nil, fmt.Errorf("open the helper's token: %w", err)
	}
	defer func() { _ = self.Close() }()
	var tok windows.Token
	if err := windows.DuplicateTokenEx(self, windows.MAXIMUM_ALLOWED, nil, windows.SecurityImpersonation, windows.TokenPrimary, &tok); err != nil {
		return nil, fmt.Errorf("copy the helper's token: %w", err)
	}
	defer func() { _ = tok.Close() }()
	if err := windows.SetTokenInformation(tok, windows.TokenSessionId, (*byte)(unsafe.Pointer(&session)), uint32(unsafe.Sizeof(session))); err != nil {
		return nil, fmt.Errorf("move the token to session %d: %w", session, err)
	}

	app, err := windows.UTF16PtrFromString(s.Exe)
	if err != nil {
		return nil, err
	}
	cmdline, err := windows.UTF16PtrFromString(UIArg0 + ` "` + pipe + `"`)
	if err != nil {
		return nil, err
	}
	dsk, err := windows.UTF16PtrFromString(desktop)
	if err != nil {
		return nil, err
	}
	si := windows.StartupInfo{Cb: uint32(unsafe.Sizeof(windows.StartupInfo{})), Desktop: dsk}
	var pi windows.ProcessInformation
	const flags = windows.CREATE_NO_WINDOW | windows.CREATE_UNICODE_ENVIRONMENT
	if err := windows.CreateProcessAsUser(tok, app, cmdline, nil, nil, false, flags, nil, nil, &si, &pi); err != nil {
		return nil, fmt.Errorf("start the prompt in session %d on %s: %w", session, desktop, err)
	}
	_ = windows.CloseHandle(pi.Thread)
	p := &winProcess{h: pi.Process, done: make(chan struct{}), waiter: make(chan struct{})}
	go func() {
		_, _ = windows.WaitForSingleObject(p.h, windows.INFINITE)
		close(p.done)
		close(p.waiter)
	}()
	return p, nil
}
