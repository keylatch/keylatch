//nolint:gosec // G103, G115: handle values and sizes here are Win32 arguments.
package contained

import (
	"cmp"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/keylatch/keylatch/internal/paths"
	"github.com/keylatch/keylatch/internal/redactor"

	"github.com/keylatch/keylatch/internal/winpipe"
)

// sandboxRequestTimeout bounds how long a connection may take to send its
// request.
const sandboxRequestTimeout = 10 * time.Second

// SandboxHelper starts each contained run of the broker as the user it is for.
// It runs as the system, the one account that may start a process with another
// account's token, and holds nothing of the broker's: for each request it takes
// the user's token from the process on the other end of the user's own pipe,
// refuses what is not an ordinary user's, and builds the AppContainer with that
// token. The user's permissions, not the helper's, decide every path of the
// project. It serves the broker service only.
type SandboxHelper struct {
	// Service is the SID of the one account whose requests are served.
	Service string
	// IsUser says whether a SID names an account a run may start as.
	IsUser func(sid string) bool
	// BrokerPipe is the name of the broker's own pipe, which the caller's
	// connection must be the server end of. Empty means BrokerPipeName.
	BrokerPipe string

	runs admission
}

// Serve answers the request on conn and holds the run for as long as conn lasts.
func (h *SandboxHelper) Serve(conn *winpipe.Conn) {
	defer func() { _ = conn.Close() }()
	r := newSandboxReader(conn)
	_ = conn.SetReadDeadline(time.Now().Add(sandboxRequestTimeout))
	var req sandboxRequest
	err := readSandboxFrame(r, &req)
	_ = conn.SetReadDeadline(time.Time{})
	// Windows names a pipe's client only after the server has read from it.
	if sid, serr := conn.ClientSID(); serr != nil || sid != h.Service {
		return
	}
	fail := func(msg string) { _ = writeSandboxFrame(conn, sandboxEvent{Error: msg}) }
	if err == nil {
		err = req.check()
	}
	// A refusal is the broker's only way to tell the user why: the pipe is held
	// open until the broker has read it, since closing a pipe discards what its
	// client has not read yet.
	if err != nil {
		fail("refused the request: " + err.Error())
		_ = conn.CloseWhenRead()
		return
	}
	child, err := h.start(conn, req)
	if err != nil {
		fail(err.Error())
		_ = conn.CloseWhenRead()
		return
	}
	if err := writeSandboxFrame(conn, sandboxEvent{Started: true}); err != nil {
		child.Kill()
	}
	// The broker's connection ends the run, as its exit does.
	go func() {
		for {
			var ctl sandboxControl
			if err := readSandboxFrame(r, &ctl); err != nil {
				child.Kill()
				return
			}
			if ctl.Signal != 0 {
				_ = child.Signal(ctl.Signal)
			}
		}
	}()
	code, werr := child.Wait()
	if werr != nil {
		fail(werr.Error())
	} else {
		if child.scanned != nil {
			_ = writeSandboxFrame(conn, sandboxEvent{Scan: child.scanned})
		}
		_ = writeSandboxFrame(conn, sandboxEvent{Exit: &code})
	}
	// The last frame must reach the broker before the pipe is disconnected.
	_ = conn.CloseWrite()
}

// start builds the run a request describes as the user whose pipe it names.
func (h *SandboxHelper) start(conn *winpipe.Conn, req sandboxRequest) (_ *winChild, retErr error) {
	pid, _, err := conn.ClientProcess()
	if err != nil {
		return nil, fmt.Errorf("could not read which process asked: %w", err)
	}
	broker, err := windows.OpenProcess(windows.PROCESS_DUP_HANDLE|windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return nil, fmt.Errorf("could not open the broker's process: %w", err)
	}
	defer func() { _ = windows.CloseHandle(broker) }()
	if sid, err := processUser(broker); err != nil || sid != h.Service {
		return nil, errors.New("the process that asked is not the broker's service")
	}
	var pipe windows.Handle
	if err := duplicateFrom(broker, req.Caller, false, &pipe); err != nil {
		return nil, err
	}
	defer func() { _ = windows.CloseHandle(pipe) }()
	if err := checkBrokerPipe(pipe, cmp.Or(h.BrokerPipe, BrokerPipeName)); err != nil {
		return nil, err
	}
	stdio := make([]windows.Handle, 3)
	defer func() {
		for _, s := range stdio {
			if s != 0 {
				_ = windows.CloseHandle(s)
			}
		}
	}()
	for i, v := range []uint64{req.Stdin, req.Stdout, req.Stderr} {
		if err := duplicateFrom(broker, v, true, &stdio[i]); err != nil {
			return nil, err
		}
	}

	var undo []func()
	unwind := func() {
		for i := len(undo) - 1; i >= 0; i-- {
			undo[i]()
		}
	}
	defer func() {
		if retErr != nil {
			unwind()
		}
	}()
	tok, facts, err := callerToken(pipe, req.Accepted)
	if err != nil {
		return nil, err
	}
	undo = append(undo, func() { _ = tok.Close() })
	if why := refuseToken(facts, req.User, h.IsUser); why != "" {
		return nil, errors.New(why)
	}
	user, err := windows.StringToSid(facts.User)
	if err != nil {
		return nil, err
	}
	release, why := h.runs.admit(facts.User)
	if why != "" {
		return nil, errors.New(why)
	}
	undo = append(undo, release)

	as := account{token: tok, user: user}
	spec, target, held, err := userPaths(as, req.Spec)
	if err != nil {
		return nil, err
	}
	// The directories stay held until the grants are taken back: the undo steps
	// run last to first, and this one is registered before the grants.
	undo = append(undo, func() {
		for _, d := range held {
			d.Close()
		}
	})
	// What the run writes is looked for as the user, which the project's own
	// permissions allow; what that account cannot read is reported as such.
	var before *redactor.Snapshot
	scanWhy := ""
	if spec.Scan != nil {
		_ = as.do(func() error { before, scanWhy = prepareScan(true, spec.Project); return nil })
	}
	grants := planGrants(spec, "", "")
	for i := range grants {
		if d := held[grants[i].Path]; d != nil {
			grants[i].Held = d
		}
	}
	c, err := startAppContainer(appContainerRun{
		spec: spec, target: target, env: spec.Env, grants: grants, as: as, container: req.Container, stdio: stdio, heldOnly: true,
	}, &undo)
	if err != nil {
		return nil, err
	}
	c.cleanup = unwind
	if plan := spec.Scan; plan != nil {
		c.scan = func() (rep *redactor.LeadReport) {
			_ = as.do(func() error { rep = finishScan(true, plan, before, scanWhy); return nil })
			return rep
		}
	}
	go c.wait()
	return c, nil
}

// duplicateFrom takes a pipe from the broker's process: the handle value names
// it there. Only a pipe is taken.
func duplicateFrom(from windows.Handle, value uint64, inherit bool, out *windows.Handle) error {
	if err := windows.DuplicateHandle(from, windows.Handle(uintptr(value)), windows.CurrentProcess(), out, 0, inherit, windows.DUPLICATE_SAME_ACCESS); err != nil {
		return fmt.Errorf("could not take a stream from the broker: %w", err)
	}
	if t, err := windows.GetFileType(*out); err != nil || t != windows.FILE_TYPE_PIPE {
		_ = windows.CloseHandle(*out)
		*out = 0
		return errors.New("a stream the broker named is not a pipe")
	}
	return nil
}

// BrokerPipeName is the name of the broker's pipe after \\.\pipe\, which the pipe
// the caller is taken from must have (brokerd.DefaultSocket).
const BrokerPipeName = "keylatch-broker"

// checkBrokerPipe fails unless the handle the broker passed as the caller's
// connection is the server end of the broker's own pipe: a client handle, or a
// handle to any other pipe, names a process that has nothing to do with the
// broker's callers, and would make a run as that process's user.
func checkBrokerPipe(pipe windows.Handle, want string) error {
	var flags uint32
	if err := windows.GetNamedPipeInfo(pipe, &flags, nil, nil, nil); err != nil {
		return fmt.Errorf("could not read the caller's pipe: %w", err)
	}
	if flags&windows.PIPE_SERVER_END == 0 {
		return errors.New("the caller's handle is not the server end of a pipe")
	}
	var buf [1024]byte
	if err := windows.GetFileInformationByHandleEx(pipe, windows.FileNameInfo, &buf[0], uint32(len(buf))); err != nil {
		return fmt.Errorf("could not read the caller's pipe name: %w", err)
	}
	n := binary.LittleEndian.Uint32(buf[:4]) / 2
	if int(n) > (len(buf)-4)/2 {
		return errors.New("the caller's pipe name is too long")
	}
	name := windows.UTF16ToString(unsafe.Slice((*uint16)(unsafe.Pointer(&buf[4])), n)) //nolint:gosec // G103: the buffer holds n UTF-16 units after the length
	if !strings.EqualFold(strings.TrimPrefix(name, `\`), want) {
		return errors.New("the caller's handle is not the broker's pipe")
	}
	return nil
}

func processUser(h windows.Handle) (string, error) {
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

// callerToken returns a primary copy of the token of the process on the other
// end of pipe, the user's own command, and what it says about the account. The
// process existed when the pipe connected: a process created after it that holds
// the same id is another one.
func callerToken(pipe windows.Handle, accepted uint64) (windows.Token, tokenFacts, error) {
	var pid uint32
	if err := windows.GetNamedPipeClientProcessId(pipe, &pid); err != nil {
		return 0, tokenFacts{}, fmt.Errorf("could not read who the user's process is: %w", err)
	}
	proc, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return 0, tokenFacts{}, fmt.Errorf("could not open the user's process: %w", err)
	}
	defer func() { _ = windows.CloseHandle(proc) }()
	var created, exited, kernel, usr windows.Filetime
	if err := windows.GetProcessTimes(proc, &created, &exited, &kernel, &usr); err != nil {
		return 0, tokenFacts{}, err
	}
	if uint64(created.HighDateTime)<<32|uint64(created.LowDateTime) > accepted {
		return 0, tokenFacts{}, errors.New("the process that holds the user's connection is not the one that connected")
	}
	var src windows.Token
	if err := windows.OpenProcessToken(proc, windows.TOKEN_DUPLICATE|windows.TOKEN_QUERY, &src); err != nil {
		return 0, tokenFacts{}, fmt.Errorf("could not open the user's token: %w", err)
	}
	defer func() { _ = src.Close() }()
	facts, err := readTokenFacts(src)
	if err != nil {
		return 0, tokenFacts{}, err
	}
	var tok windows.Token
	if err := windows.DuplicateTokenEx(src, windows.MAXIMUM_ALLOWED, nil, windows.SecurityImpersonation, windows.TokenPrimary, &tok); err != nil {
		return 0, tokenFacts{}, fmt.Errorf("could not copy the user's token: %w", err)
	}
	if err := alignSession(tok); err != nil {
		_ = tok.Close()
		return 0, tokenFacts{}, err
	}
	return tok, facts, nil
}

// sessionToSet is the session the helper's copy of a caller's token is set to:
// the helper's own, when the caller's is another. Every process of a job runs in
// the session of the job, and the helper makes the job in its own.
func sessionToSet(token, own uint32) (session uint32, change bool) { return own, token != own }

// sessionOf is the session a token belongs to.
func sessionOf(tok windows.Token) (uint32, error) {
	var id, n uint32
	if err := windows.GetTokenInformation(tok, windows.TokenSessionId, (*byte)(unsafe.Pointer(&id)), uint32(unsafe.Sizeof(id)), &n); err != nil {
		return 0, err
	}
	return id, nil
}

// ownSession is the session the helper runs in.
func ownSession() (uint32, error) {
	var id uint32
	err := windows.ProcessIdToSessionId(windows.GetCurrentProcessId(), &id)
	return id, err
}

// alignSession moves the helper's copy of the caller's token into the helper's
// session, which takes the privilege to act as part of the operating system for
// this call only. The copy is the helper's: the caller's own token is untouched.
func alignSession(tok windows.Token) error {
	have, err := sessionOf(tok)
	if err != nil {
		return fmt.Errorf("could not read the user's session: %w", err)
	}
	own, err := ownSession()
	if err != nil {
		return fmt.Errorf("could not read the helper's session: %w", err)
	}
	want, change := sessionToSet(have, own)
	if !change {
		return nil
	}
	// The privilege is enabled on a token of this thread alone: the process's
	// threads share the process's token, and a thread that disabled the privilege after use
	// would take it from another that was about to need it.
	runtime.LockOSThread()
	if err := windows.ImpersonateSelf(windows.SecurityImpersonation); err != nil {
		runtime.UnlockOSThread()
		return fmt.Errorf("could not act as the helper on one thread: %w", err)
	}
	defer func() {
		if windows.RevertToSelf() == nil {
			runtime.UnlockOSThread()
		}
	}()
	var self windows.Token
	if err := windows.OpenThreadToken(windows.CurrentThread(), windows.TOKEN_ADJUST_PRIVILEGES|windows.TOKEN_QUERY, true, &self); err != nil {
		return err
	}
	defer func() { _ = self.Close() }()
	var luid windows.LUID
	if err := windows.LookupPrivilegeValue(nil, windows.StringToUTF16Ptr("SeTcbPrivilege"), &luid); err != nil {
		return err
	}
	p := windows.Tokenprivileges{PrivilegeCount: 1, Privileges: [1]windows.LUIDAndAttributes{{Luid: luid, Attributes: windows.SE_PRIVILEGE_ENABLED}}}
	if err := windows.AdjustTokenPrivileges(self, false, &p, 0, nil, nil); err != nil {
		return fmt.Errorf("could not enable the privilege to change a token's session: %w", err)
	}
	if err := windows.SetTokenInformation(tok, windows.TokenSessionId, (*byte)(unsafe.Pointer(&want)), uint32(unsafe.Sizeof(want))); err != nil {
		return fmt.Errorf("could not move the user's token from session %d to the helper's %d: %w", have, own, err)
	}
	return nil
}

// tokenInfoAppContainer is the TokenIsAppContainer information class.
const tokenInfoAppContainer = 29

func readTokenFacts(tok windows.Token) (tokenFacts, error) {
	u, err := tok.GetTokenUser()
	if err != nil {
		return tokenFacts{}, err
	}
	f := tokenFacts{User: u.User.Sid.String(), Elevated: tok.IsElevated()}
	if u.User.Attributes&windows.SE_GROUP_USE_FOR_DENY_ONLY != 0 {
		return tokenFacts{}, errors.New("the user's token names its account only to deny access")
	}
	groups, err := tok.GetTokenGroups()
	if err != nil {
		return tokenFacts{}, err
	}
	for _, g := range groups.AllGroups() {
		if g.Attributes&windows.SE_GROUP_ENABLED != 0 && g.Attributes&windows.SE_GROUP_USE_FOR_DENY_ONLY == 0 {
			f.Groups = append(f.Groups, g.Sid.String())
		}
	}
	// The integrity level is the last sub-authority of the mandatory label's SID.
	var n uint32
	_ = windows.GetTokenInformation(tok, windows.TokenIntegrityLevel, nil, 0, &n)
	buf := make([]byte, n)
	if err := windows.GetTokenInformation(tok, windows.TokenIntegrityLevel, &buf[0], n, &n); err != nil {
		return tokenFacts{}, err
	}
	label := (*windows.Tokenmandatorylabel)(unsafe.Pointer(&buf[0]))
	// Read from the SID's text, whose last field is the level, not through its
	// sub-authority accessors, which hand back pointers into memory the system owns.
	text := label.Label.Sid.String()
	level, err := strconv.ParseUint(text[strings.LastIndexByte(text, '-')+1:], 10, 32)
	if err != nil {
		return tokenFacts{}, fmt.Errorf("the integrity level %q is not a number", text)
	}
	f.Integrity = uint32(level)
	var isAC uint32
	if err := windows.GetTokenInformation(tok, tokenInfoAppContainer, (*byte)(unsafe.Pointer(&isAC)), uint32(unsafe.Sizeof(isAC)), &n); err != nil {
		return tokenFacts{}, err
	}
	f.AppContainer = isAC != 0
	return f, nil
}

// userPaths opens the paths of a spec as the user, whose own permissions decide
// what exists for it, and holds each directory the run is granted until the
// caller lets it go. A path the run reaches, once opened, is compared by what it
// is on the disk against the user's credentials and the broker's state, so a
// junction, a substitute drive or a \\?\ spelling reaches the same answer. A
// project the user does not own is refused. The credentials and the caches come
// from the user's profile, which the token names; a request names neither and can
// only add paths to refuse.
func userPaths(as account, spec Spec) (Spec, string, map[string]*heldDir, error) {
	var target string
	held := map[string]*heldDir{}
	err := as.do(func() error {
		if len(spec.ReadWrite) > 0 {
			return errors.New("a run started by the broker is given no extra writable path")
		}
		profile, err := as.profileDir()
		if err != nil {
			return fmt.Errorf("the user's profile directory: %w", err)
		}
		forbidden := slices.Concat(CredentialDirs(profile), paths.BrokerStateRoots(), spec.Deny)
		project, err := holdDir(spec.Project)
		if err != nil {
			return fmt.Errorf("working directory: %w", err)
		}
		held[project.final] = project
		if filepath.VolumeName(project.final)+`\` == project.final {
			return fmt.Errorf("%s cannot be the project of a contained run", project.final)
		}
		if msg := refuseReachingHeld(project, forbidden); msg != "" {
			return errors.New(msg)
		}
		if owner, err := project.ownerOf(); err != nil || !owner.Equals(as.user) {
			return fmt.Errorf("%s is not owned by you, and a contained run uses only a project its user owns", project.final)
		}
		if spec.Dir == "" || spec.Dir == spec.Project {
			spec.Dir = project.final
		}
		spec.Project = project.final
		caches := map[string]bool{}
		for _, c := range ToolchainCaches(profile) {
			caches[strings.ToLower(filepath.Clean(c))] = true
		}
		var readOnly []string
		for _, p := range spec.ReadOnly {
			if !caches[strings.ToLower(filepath.Clean(p))] {
				return fmt.Errorf("%s is not one of the toolchain caches, which are all a run started by the broker is given read-only", p)
			}
			d, err := holdDir(p)
			if err != nil {
				continue
			}
			if same := held[d.final]; same != nil {
				// The cache is the project, or one already held: one handle names it.
				d.Close()
				d = same
			} else {
				held[d.final] = d
			}
			if msg := refuseReachingHeld(d, forbidden); msg != "" {
				return errors.New(msg)
			}
			readOnly = append(readOnly, d.final)
		}
		spec.ReadOnly = readOnly
		if target, err = lookPathIn(spec.Env, spec.Argv[0], []string{".exe", ".com"}); err != nil {
			return err
		}
		f, err := os.Open(target)
		if err != nil {
			return fmt.Errorf("%s cannot be run by you: %w", target, err)
		}
		_ = f.Close()
		return nil
	})
	if err != nil {
		for _, d := range held {
			d.Close()
		}
		return spec, "", nil, err
	}
	return spec, target, held, nil
}

// windowsWithin reports whether path is dir or below it, ignoring case.
func windowsWithin(path, dir string) bool {
	path, dir = strings.ToLower(filepath.Clean(path)), strings.ToLower(filepath.Clean(dir))
	return path == dir || strings.HasPrefix(path, strings.TrimSuffix(dir, `\`)+`\`)
}
