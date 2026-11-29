package control

import (
	"errors"
	"fmt"
	"net"

	"github.com/keylatch/keylatch/internal/winpeer"
	"github.com/keylatch/keylatch/internal/winpipe"
)

// openProc opens the client process for the advisory details; tests replace it.
var openProc = func(pid int) (*winpeer.Proc, error) { return winpeer.Open(pid) }

// peerOf is the Unix-socket peer lookup; the Windows daemon serves a named pipe
// and identifies its clients with peerOfPipe.
func peerOf(*net.UnixConn) (Peer, error) {
	return Peer{}, errors.New("control: Unix socket peers are not identified on Windows; use the named pipe")
}

// peerOfPipe identifies the client of a server-side pipe connection. The server
// must have read from the pipe already (impersonation needs it).
//
// The SID is authoritative: it comes from impersonating the client on the pipe
// (ClientSID), so a pid that exits and is reused between
// GetNamedPipeClientProcessId and OpenProcess cannot change it. The process
// details (pid, creation time, exe, parent) are advisory, used for caller
// classification and the Verify pin; a failure to open the process is an error,
// because an unpinned pid cannot classify. The handle stays open until release
// is called. UID is left for the caller.
func peerOfPipe(c Conn) (p Peer, release func(), err error) {
	pc, ok := c.(*winpipe.Conn)
	if !ok {
		return Peer{}, nil, winpipe.ErrUnsupported
	}
	sid, err := pc.ClientSID()
	if err != nil {
		return Peer{}, nil, fmt.Errorf("control: read the pipe client's account: %w", err)
	}
	pid, session, err := pc.ClientProcess()
	if err != nil {
		return Peer{}, nil, fmt.Errorf("control: pipe client process: %w", err)
	}
	if pid == 0 {
		return Peer{}, nil, errors.New("control: the pipe client has no process id")
	}
	proc, err := openProc(int(pid))
	if err != nil {
		return Peer{}, nil, fmt.Errorf("control: open the pipe client process: %w", err)
	}
	start, _ := proc.Start()
	p = Peer{
		PID: int(pid), SID: sid, Session: session, Start: start, Exe: proc.Exe(), ParentPID: proc.ParentPID(),
		// The open handle keeps the pid from being reused, so liveness is the pin.
		Verify: func() error {
			if !proc.Alive() {
				return errors.New("control: the pipe client is no longer the process that connected")
			}
			return nil
		},
	}
	return p, proc.Close, nil
}
