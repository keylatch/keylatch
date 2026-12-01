package brokerd

import (
	"errors"
	"fmt"
	"log/slog"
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
	// Created is the process creation time as a FILETIME count.
	Created() uint64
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
	// Accepted is when the server saw the client connect, as a FILETIME count.
	Accepted(control.Conn) uint64
	Open(pid int) (winProc, error)
	// Token returns the account SID, enabled groups and logon session of the
	// pipe client's token, read on the connection once the request has begun
	// to arrive.
	Token(control.Conn) (sid string, groups []string, session uint32, err error)
	// Describe has the system helper, which may open any process, describe
	// the process pid created at created: its token's account, groups and
	// logon session, its parent and its image.
	Describe(pid int, created uint64) (ProcessIdentity, error)
}

// ErrNotInteractive means the client does not run in an interactive logon
// session.
var ErrNotInteractive = errors.New("brokerd: the peer is not in an interactive logon session")

// describedKey names one process for its lifetime: its pid and creation time.
type describedKey struct {
	pid     int
	created uint64
}

// ErrTokenSession means the token a client connected with is not its process's
// own: another account, or another logon session.
var ErrTokenSession = errors.New("brokerd: the client did not connect with its own token")

// ErrNotDescribed means the system helper could not describe the client
// process, so it has no proven account.
var ErrNotDescribed = errors.New("brokerd: the client process could not be described")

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
	// The client's process existed when it connected. A process with its pid
	// that was created later is another one, which took the pid after the
	// client exited: it is not the client, whoever holds the connection now.
	if accepted := w.Sys.Accepted(c); accepted == 0 || proc.Created() > accepted {
		proc.Close()
		return nil, fmt.Errorf("%w: the process with the client's pid was created after the client connected", ErrPeerGone)
	}
	sid, err := proc.SID()
	groups, exe, ppid := proc.Groups(), proc.Exe(), proc.ParentPID()
	if errors.Is(err, errTokenDenied) {
		// The broker service may not open another account's process, nor
		// read a service's token. The system helper, which may, reads the
		// token, named by its pid and creation time; a pid that names another
		// process by then is not described.
		d, derr := w.Sys.Describe(pid, proc.Created())
		if derr != nil {
			proc.Close()
			slog.Warn("the system helper did not describe a client", "pid", pid, "error", derr)
			return nil, ErrNotDescribed
		}
		if d.Session != session {
			proc.Close()
			return nil, fmt.Errorf("%w: the process is of logon session %d, its connection of session %d", ErrTokenSession, d.Session, session)
		}
		sid, groups, exe, ppid, err = d.SID, d.Groups, d.Exe, d.PPID, nil
	}
	if err != nil {
		proc.Close()
		return nil, fmt.Errorf("brokerd: read the peer's token: %w", err)
	}
	service := session == 0 && len(serviceSIDs(sid, groups)) > 0
	switch {
	case service:
	case session == 0:
		proc.Close()
		return nil, ErrNotInteractive
	case !IsUserSID(sid):
		proc.Close()
		return nil, fmt.Errorf("%w: %s", ErrNotUser, sid)
	}
	// The process token is the account. The token the client connected with
	// must agree with it, account and logon session, so a client that
	// connects while impersonating another account is refused rather than
	// served as either.
	tokSID, _, tokSession, err := w.Sys.Token(c)
	switch {
	case err != nil:
		proc.Close()
		return nil, fmt.Errorf("%w: %v", ErrTokenSession, err)
	case tokSID != sid || tokSession != session:
		proc.Close()
		return nil, fmt.Errorf("%w: the client connected as %s in session %d, its process runs as %s in session %d", ErrTokenSession, tokSID, tokSession, sid, session)
	}
	if service {
		return w.identifyService(pid, sid, proc, exe, ppid)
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
	id := &Identity{UID: uid, PID: pid, Start: start, SID: sid, Session: session, Exe: exe, ParentPID: ppid, pin: &winPin{proc: proc}}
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
// and nothing else. sid, exe and ppid come from its process token, read here
// or by the system helper.
func (w WindowsIdentifier) identifyService(pid int, sid string, proc winProc, exe string, ppid int) (*Identity, error) {
	start, err := proc.Start()
	if err != nil {
		proc.Close()
		return nil, errors.Join(ErrPeerGone, err)
	}
	id := &Identity{PID: pid, Start: start, SID: sid, ServiceOnly: true, Exe: exe, ParentPID: ppid, pin: &winPin{proc: proc}}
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
