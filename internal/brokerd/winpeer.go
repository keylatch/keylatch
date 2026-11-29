package brokerd

import (
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/keylatch/keylatch/internal/control"
)

// winProc is an open handle to a client process. Holding the handle keeps the
// process object alive, so its PID cannot be reused while the handle is open.
type winProc interface {
	// SID is the account SID of the process token.
	SID() (string, error)
	// Start is the process creation time.
	Start() (string, error)
	// Groups are the SIDs of the enabled groups of the process token.
	Groups() []string
	Exe() string
	ParentPID() int
	// Alive reports whether the process is still running.
	Alive() bool
	Close()
}

// winSystem is the set of Windows calls peer identification makes; tests
// replace it.
type winSystem interface {
	// Client returns the process id and logon session of the pipe client
	// (GetNamedPipeClientProcessId, GetNamedPipeClientSessionId).
	Client(control.Conn) (pid int, session uint32, err error)
	Open(pid int) (winProc, error)
}

// ErrNotInteractive means the client does not run in an interactive logon
// session.
var ErrNotInteractive = errors.New("brokerd: the peer is not in an interactive logon session")

// ErrNotUser means the peer's token belongs to an account that is not a user of
// the broker.
var ErrNotUser = errors.New("brokerd: the peer's account is not a user account")

// WindowsIdentifier identifies pipe clients by their process token.
type WindowsIdentifier struct {
	Sys      winSystem
	Accounts *AccountMap
}

// Identify implements the Config.Identify contract.
func (w WindowsIdentifier) Identify(c control.Conn) (*Identity, error) {
	pid, session, err := w.Sys.Client(c)
	if err != nil {
		return nil, err
	}
	if pid <= 0 {
		return nil, ErrNoPID
	}
	proc, err := w.Sys.Open(pid)
	if err != nil {
		return nil, errors.Join(ErrPeerGone, err)
	}
	sid, err := proc.SID()
	switch {
	case errors.Is(err, errTokenDenied) && session == 0:
		// A service's token is not readable by every account. The token of the
		// connection, read once the request is in, names the account.
		return w.identifyService(pid, "", proc)
	case err != nil:
		proc.Close()
		return nil, fmt.Errorf("brokerd: read the peer's token: %w", err)
	case session == 0 && len(serviceSIDs(sid, proc.Groups())) > 0:
		return w.identifyService(pid, sid, proc)
	}
	if session == 0 {
		proc.Close()
		return nil, ErrNotInteractive
	}
	if !IsUserSID(sid) {
		proc.Close()
		return nil, fmt.Errorf("%w: %s", ErrNotUser, sid)
	}
	start, err := proc.Start()
	if err != nil {
		proc.Close()
		return nil, errors.Join(ErrPeerGone, err)
	}
	uid, err := w.Accounts.UID(sid)
	if err != nil {
		proc.Close()
		return nil, err
	}
	id := &Identity{UID: uid, PID: pid, Start: start, SID: sid, Session: session, Exe: proc.Exe(), ParentPID: proc.ParentPID(), pin: &winPin{proc: proc}}
	if err := id.Verify(); err != nil {
		id.Close()
		return nil, err
	}
	return id, nil
}

// errTokenDenied is what a process reports when this account may not read its
// token.
var errTokenDenied = errors.New("brokerd: the process token cannot be read")

// identifyService identifies a process in session 0, where services run, that
// may be a service. It has no account of its own in the broker's partitions and
// is marked service-only, so the daemon serves it the release of a credential
// and nothing else. sid is empty when the process token could not be read; the
// release then rests on the token of the connection alone.
func (w WindowsIdentifier) identifyService(pid int, sid string, proc winProc) (*Identity, error) {
	start, err := proc.Start()
	if err != nil {
		proc.Close()
		return nil, errors.Join(ErrPeerGone, err)
	}
	id := &Identity{PID: pid, Start: start, SID: sid, ServiceOnly: true, Exe: proc.Exe(), ParentPID: proc.ParentPID(), pin: &winPin{proc: proc}}
	if err := id.Verify(); err != nil {
		id.Close()
		return nil, err
	}
	return id, nil
}

// serviceSIDPrefix starts every per-service SID: the service authority 5-80.
const serviceSIDPrefix = "S" + "-1-5-80-"

// isServiceSID reports whether sid is a per-service SID: the service authority
// (5-80) followed by the five sub-authorities of a name hash. The SID of the
// group of all services (S-1-5-80-0) is not one.
func isServiceSID(sid string) bool {
	rest, ok := strings.CutPrefix(sid, serviceSIDPrefix)
	return ok && len(strings.Split(rest, "-")) == 5
}

// serviceSIDs returns the per-service SIDs among the token's account SID and
// its enabled groups, without repeats.
func serviceSIDs(user string, groups []string) []string {
	var out []string
	for _, s := range append([]string{user}, groups...) {
		if isServiceSID(s) && !slices.Contains(out, s) {
			out = append(out, s)
		}
	}
	return out
}

type winPin struct{ proc winProc }

func (p *winPin) verify(id *Identity) error {
	if !p.proc.Alive() {
		return ErrPeerGone
	}
	if start, err := p.proc.Start(); err != nil || start != id.Start {
		return ErrPeerGone
	}
	return nil
}

func (p *winPin) close() { p.proc.Close() }
