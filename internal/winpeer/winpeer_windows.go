//go:build windows

package winpeer

import (
	"errors"
	"strconv"
	"unsafe"

	"golang.org/x/sys/windows"
)

// ErrTokenDenied means the process token cannot be read by this account.
var ErrTokenDenied = errors.New("winpeer: the process token cannot be read")

// ErrDenyOnlyUser means the user SID of the token only denies access, as in a
// restricted token, so it does not name the account.
var ErrDenyOnlyUser = errors.New("winpeer: the token's user SID is for deny only")

// Proc is an open handle to a process. Holding the handle keeps the process
// object alive, so its pid cannot be reused while the handle is open. A
// process of another account that this account may not open has no handle: it
// is known from the process list by its pid and creation time.
type Proc struct {
	h       windows.Handle
	pid     uint32
	created uint64
	sid     string
	// groups are the SIDs of the token's enabled groups.
	groups []string
	// denied is set when the process token could not be opened for reading: a
	// service's token is not readable by every account.
	denied bool
	start  string
	exe    string
	ppid   int
}

// Open opens the process pid and reads its token SID and creation time. A
// process this account may not open is described from the process list
// instead, without its token.
func Open(pid int) (*Proc, error) {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(pid)) //nolint:gosec // G115: a PID is non-negative
	if errors.Is(err, windows.ERROR_ACCESS_DENIED) {
		// Another account's process: the broker service may not open it.
		return openListed(pid)
	}
	if err != nil {
		return nil, err
	}
	sid, groups, err := tokenIdentity(h)
	denied := errors.Is(err, windows.ERROR_ACCESS_DENIED)
	if err != nil && !denied {
		_ = windows.CloseHandle(h)
		return nil, err
	}
	var created, exited, kernel, usr windows.Filetime
	if err := windows.GetProcessTimes(h, &created, &exited, &kernel, &usr); err != nil {
		_ = windows.CloseHandle(h)
		return nil, err
	}
	c := uint64(created.HighDateTime)<<32 | uint64(created.LowDateTime)
	return &Proc{
		h:       h,
		pid:     uint32(pid), //nolint:gosec // G115: see above
		created: c,
		sid:     sid,
		groups:  groups,
		denied:  denied,
		start:   strconv.FormatUint(c, 10),
		exe:     imagePath(h),
		ppid:    parentOf(uint32(pid)), //nolint:gosec // G115: see above
	}, nil
}

// PID is the process id.
func (p *Proc) PID() uint32 { return p.pid }

// Created is the process creation time as a FILETIME count.
func (p *Proc) Created() uint64 { return p.created }

// SIDOf returns the account SID of the process pid.
func SIDOf(pid uint32) (string, error) {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return "", err
	}
	defer func() { _ = windows.CloseHandle(h) }()
	return tokenSID(h)
}

// Self returns the account SID of the current process.
func Self() (string, error) { return SIDOf(windows.GetCurrentProcessId()) }

// tokenIdentity returns the account SID of the process token and the SIDs of
// its enabled groups. A group that only denies access does not count.
func tokenIdentity(h windows.Handle) (string, []string, error) {
	var tok windows.Token
	if err := windows.OpenProcessToken(h, windows.TOKEN_QUERY, &tok); err != nil {
		return "", nil, err
	}
	defer func() { _ = tok.Close() }()
	user, err := tok.GetTokenUser()
	if err != nil {
		return "", nil, err
	}
	if user.User.Attributes&windows.SE_GROUP_USE_FOR_DENY_ONLY != 0 {
		return "", nil, ErrDenyOnlyUser
	}
	g, err := tok.GetTokenGroups()
	if err != nil {
		return "", nil, err
	}
	var groups []string
	for _, e := range g.AllGroups() {
		if e.Attributes&windows.SE_GROUP_ENABLED != 0 && e.Attributes&windows.SE_GROUP_USE_FOR_DENY_ONLY == 0 {
			groups = append(groups, e.Sid.String())
		}
	}
	return user.User.Sid.String(), groups, nil
}

func tokenSID(h windows.Handle) (string, error) {
	var tok windows.Token
	if err := windows.OpenProcessToken(h, windows.TOKEN_QUERY, &tok); err != nil {
		return "", err
	}
	defer func() { _ = tok.Close() }()
	user, err := tok.GetTokenUser()
	if err != nil {
		return "", err
	}
	return user.User.Sid.String(), nil
}

func imagePath(h windows.Handle) string {
	const imagePathChars = windows.MAX_LONG_PATH
	buf := make([]uint16, imagePathChars)
	n := uint32(imagePathChars)
	if err := windows.QueryFullProcessImageName(h, 0, &buf[0], &n); err != nil {
		return ""
	}
	return windows.UTF16ToString(buf[:n])
}

func parentOf(pid uint32) int {
	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return 0
	}
	defer func() { _ = windows.CloseHandle(snap) }()
	var e windows.ProcessEntry32
	e.Size = uint32(unsafe.Sizeof(e))
	for err := windows.Process32First(snap, &e); err == nil; err = windows.Process32Next(snap, &e) {
		if e.ProcessID == pid {
			return int(e.ParentProcessID)
		}
	}
	return 0
}

// SID is the account SID of the process token, or ErrTokenDenied when this
// account may not read the token.
func (p *Proc) SID() (string, error) {
	if p.denied {
		return "", ErrTokenDenied
	}
	return p.sid, nil
}

// Groups is the SIDs of the enabled groups of the process token.
func (p *Proc) Groups() []string { return p.groups }

// Start is the process creation time as a FILETIME count.
func (p *Proc) Start() (string, error) { return p.start, nil }

// Exe is the process image path, empty when unreadable.
func (p *Proc) Exe() string { return p.exe }

// ParentPID is the parent process id, 0 when unknown.
func (p *Proc) ParentPID() int { return p.ppid }

// Close releases the handle, if there is one.
func (p *Proc) Close() {
	if p.h != 0 {
		_ = windows.CloseHandle(p.h)
	}
}

// stillActive is the exit code GetExitCodeProcess reports for a running process.
const stillActive = 259

// Alive reports whether the process has not exited. The open handle keeps its
// pid from being reused, so a live handle is the same process that connected.
// A process counts as alive only when both signals agree: its exit time is
// still zero and its exit code is STILL_ACTIVE. Either signal alone can be
// wrong (a process may exit with code 259, and the exit time is documented as
// undefined while it runs), so an error or any sign of an exit means gone.
// Both calls need only the query right the handle was opened with; waiting on
// the handle would also need SYNCHRONIZE, which another account's process may
// not grant.
//
// A process known from the process list is alive while the list still names a
// process with its pid and creation time.
func (p *Proc) Alive() bool {
	if p.h == 0 {
		l, err := listProcess(p.pid)
		return err == nil && l.created == p.created
	}
	var created, exited, kernel, usr windows.Filetime
	if err := windows.GetProcessTimes(p.h, &created, &exited, &kernel, &usr); err != nil {
		return false
	}
	if exited.HighDateTime != 0 || exited.LowDateTime != 0 {
		return false
	}
	var code uint32
	if err := windows.GetExitCodeProcess(p.h, &code); err != nil {
		return false
	}
	return code == stillActive
}
