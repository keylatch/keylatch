//go:build windows

package winpeer

import (
	"errors"
	"fmt"
	"unsafe"

	"golang.org/x/sys/windows"
)

// ErrNotThatProcess means the pid names another process than the one asked
// about: its creation time differs, so the pid was reused.
var ErrNotThatProcess = errors.New("winpeer: the pid names another process now")

// Description is what an account that may open any process (the system) reads
// about one process for an account that may not.
type Description struct {
	SID     string
	Groups  []string
	Session uint32
	PPID    int
	Created uint64
	Exe     string
}

// Describe opens the process pid and describes it, provided it is the process
// that was created at created. The creation time is read from the open handle,
// which keeps the pid from being reused, before anything else is read from it,
// so every field describes that one process.
func Describe(pid uint32, created uint64) (Description, error) {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return Description{}, err
	}
	defer func() { _ = windows.CloseHandle(h) }()
	var c, exited, kernel, usr windows.Filetime
	if err := windows.GetProcessTimes(h, &c, &exited, &kernel, &usr); err != nil {
		return Description{}, err
	}
	if got := uint64(c.HighDateTime)<<32 | uint64(c.LowDateTime); got != created {
		return Description{}, fmt.Errorf("%w: process %d was created at %d, not %d", ErrNotThatProcess, pid, got, created)
	}
	sid, groups, err := tokenIdentity(h)
	if err != nil {
		return Description{}, err
	}
	session, err := tokenSession(h)
	if err != nil {
		return Description{}, err
	}
	return Description{SID: sid, Groups: groups, Session: session, PPID: parentOf(pid), Created: created, Exe: imagePath(h)}, nil
}

func tokenSession(h windows.Handle) (uint32, error) {
	var tok windows.Token
	if err := windows.OpenProcessToken(h, windows.TOKEN_QUERY, &tok); err != nil {
		return 0, err
	}
	defer func() { _ = tok.Close() }()
	var session, n uint32
	if err := windows.GetTokenInformation(tok, windows.TokenSessionId, (*byte)(unsafe.Pointer(&session)), uint32(unsafe.Sizeof(session)), &n); err != nil {
		return 0, err
	}
	return session, nil
}
