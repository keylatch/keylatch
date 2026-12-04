//nolint:gosec // G103, G115: every unsafe pointer and size here is a Win32 argument for a struct of this package.
package contained

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	procThreadAttributeHandleList           = 0x00020002
	procThreadAttributeSecurityCapabilities = 0x00020009
	errorAlreadyExists                      = 0x800700B7
	jobObjectCPUEnable                      = 0x1
	jobObjectCPUHardCap                     = 0x4
	uiLimits                                = windows.JOB_OBJECT_UILIMIT_DESKTOP | windows.JOB_OBJECT_UILIMIT_DISPLAYSETTINGS |
		windows.JOB_OBJECT_UILIMIT_EXITWINDOWS | windows.JOB_OBJECT_UILIMIT_GLOBALATOMS | windows.JOB_OBJECT_UILIMIT_HANDLES |
		windows.JOB_OBJECT_UILIMIT_READCLIPBOARD | windows.JOB_OBJECT_UILIMIT_SYSTEMPARAMETERS | windows.JOB_OBJECT_UILIMIT_WRITECLIPBOARD
)

var (
	userenv         = windows.NewLazySystemDLL("userenv.dll")
	createProfile   = userenv.NewProc("CreateAppContainerProfile")
	deriveSID       = userenv.NewProc("DeriveAppContainerSidFromAppContainerName")
	deleteProfile   = userenv.NewProc("DeleteAppContainerProfile")
	firewallapi     = windows.NewLazySystemDLL("firewallapi.dll")
	netIsoGetConfig = firewallapi.NewProc("NetworkIsolationGetAppContainerConfig")
	netIsoSetConfig = firewallapi.NewProc("NetworkIsolationSetAppContainerConfig")
	createJob       = windows.NewLazySystemDLL("kernel32.dll").NewProc("CreateJobObjectW")
)

type securityCapabilities struct {
	AppContainerSid *windows.SID
	Capabilities    *windows.SIDAndAttributes
	CapabilityCount uint32
	Reserved        uint32
}

type cpuRateControl struct {
	ControlFlags uint32
	CPURate      uint32
}

// Probe reports whether the AppContainer and job object APIs are present.
func Probe() Report {
	return appContainerReport(createProfile.Find(), createJob.Find())
}

type winChild struct {
	process windows.Handle
	job     windows.Handle
	stdin   *os.File
	stdout  *os.File
	stderr  *os.File
	done    chan struct{}
	exit    int
	err     error
	cleanup func()
	once    sync.Once
	mu      sync.Mutex
	over    bool
}

// Start launches spec in an AppContainer that holds no capabilities, inside a
// job object that bounds it. An AppContainer cannot reach the network or other
// users' files unless granted; the loopback exemption and the directory grants
// below are everything the child is given. The exemption covers every loopback
// port, so connection filters narrow the container to the forwarder's ports.
func (n *Native) Start(spec Spec) (Child, error) {
	if err := spec.Validate(); err != nil {
		return nil, err
	}
	if spec.TTY != nil {
		return nil, errors.New("contained: terminal runs are not supported on Windows")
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
	systemRoot := os.Getenv("SystemRoot")
	if systemRoot == "" {
		systemRoot = `C:\Windows`
	}
	env := windowsEnv(hostEnv(spec), home, tmp, systemRoot)
	if spec.Dir == "" {
		spec.Dir = spec.Project
	}
	target, err := lookPathIn(env, spec.Argv[0], []string{".exe", ".com"})
	if err != nil {
		return nil, err
	}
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

	var undo []func()
	cleanup := func() {
		for i := len(undo) - 1; i >= 0; i-- {
			undo[i]()
		}
		_ = l.Close()
		_ = os.RemoveAll(home)
		_ = os.RemoveAll(tmp)
	}
	self, err := ownAccount()
	if err != nil {
		cleanup()
		return nil, err
	}
	name, err := newContainerName(spec.RootDir)
	if err != nil {
		cleanup()
		return nil, err
	}
	c, err := startAppContainer(appContainerRun{spec: spec, target: target, env: env, grants: planGrants(spec, home, tmp), as: self, container: name}, &undo)
	if err != nil {
		cleanup()
		return nil, err
	}
	c.cleanup = cleanup
	go c.wait()
	return c, nil
}

// account is who an AppContainer runs as: the calling process's own, or the
// holder of a primary token the caller was given.
type account struct {
	// token is the primary token of the account; zero is the process's own.
	token windows.Token
	// user is the account's SID.
	user *windows.SID
	// profile names the account's profile directory where the token cannot (a
	// test's); empty asks the token.
	profile string
}

// profileDir is the account's profile directory, which holds its credentials and
// its caches.
func (a account) profileDir() (string, error) {
	switch {
	case a.profile != "":
		return a.profile, nil
	case a.token != 0:
		return a.token.GetUserProfileDirectory()
	}
	return os.UserHomeDir()
}

// ownAccount is the account of the calling process.
func ownAccount() (account, error) {
	u, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return account{}, fmt.Errorf("contained: read the user of the process: %w", err)
	}
	return account{user: u.User.Sid}, nil
}

// do runs f with the permissions of the account, so the system decides what
// the account may open and change. On a thread of its own: a thread that cannot
// give the token back is not returned to the pool.
func (a account) do(f func() error) error {
	if a.token == 0 {
		return f()
	}
	runtime.LockOSThread()
	var imp windows.Token
	if err := windows.DuplicateTokenEx(a.token, windows.MAXIMUM_ALLOWED, nil, windows.SecurityImpersonation, windows.TokenImpersonation, &imp); err != nil {
		runtime.UnlockOSThread()
		return fmt.Errorf("contained: copy the account's token: %w", err)
	}
	defer func() { _ = imp.Close() }()
	if err := windows.SetThreadToken(nil, imp); err != nil {
		runtime.UnlockOSThread()
		return fmt.Errorf("contained: act as the account: %w", err)
	}
	defer func() {
		if windows.RevertToSelf() == nil {
			runtime.UnlockOSThread()
		}
	}()
	return f()
}

// appContainerRun is one run for startAppContainer.
type appContainerRun struct {
	spec   Spec
	target string
	env    []string
	grants []aclGrant
	as     account
	// container names the AppContainer profile of the run.
	container string
	// stdio are the child's standard input, output and error, inheritable
	// handles the caller keeps ownership of. Without them the run makes pipes
	// and holds their parent ends.
	stdio []windows.Handle
	// heldOnly refuses a grant to a directory that is not held open: the run is
	// started for another account, whose paths are never changed by name.
	heldOnly bool
}

// newContainerName names the profile of one run: the daemon's, and a nonce.
func newContainerName(rootDir string) (string, error) {
	var nonce [6]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return "", err
	}
	return appContainerName(rootDir) + "." + hex.EncodeToString(nonce[:]), nil
}

func startAppContainer(r appContainerRun, undo *[]func()) (_ *winChild, retErr error) {
	spec := r.spec
	name := r.container
	sid, err := createAppContainer(name)
	if err != nil {
		return nil, fmt.Errorf("contained: create the AppContainer: %w", err)
	}
	*undo = append(*undo, func() { dropAppContainer(name) })
	if err := exemptLoopback(sid, undo); err != nil {
		return nil, fmt.Errorf("contained: allow loopback for the AppContainer (the service account is required): %w", err)
	}
	unrestrict, err := restrictConnections(sid, append([]int{spec.ProxyPort}, spec.ConnectPorts...))
	if err != nil {
		return nil, fmt.Errorf("contained: limit the AppContainer to the forwarder's ports: %w", err)
	}
	*undo = append(*undo, unrestrict)
	for _, g := range r.grants {
		change := func(mode windows.ACCESS_MODE) error {
			if held, ok := g.Held.(*heldDir); ok && held != nil {
				return grantHeld(held, sid, g.Write, mode)
			}
			if r.heldOnly {
				return errors.New("the directory is not held open, and a run for another account changes no access list by name")
			}
			return changeAccess(g.Path, sid, g.Write, mode)
		}
		if err := r.as.do(func() error { return change(windows.GRANT_ACCESS) }); err != nil {
			return nil, fmt.Errorf("contained: grant access to %s: %w", g.Path, err)
		}
		*undo = append(*undo, func() { _ = r.as.do(func() error { return change(windows.REVOKE_ACCESS) }) })
	}
	jobSA, err := jobSecurity(r.heldOnly)
	if err != nil {
		return nil, err
	}
	job, err := newJob(planJob(spec.Limits, runtime.NumCPU()), jobSA)
	if err != nil {
		return nil, err
	}
	*undo = append(*undo, func() { _ = windows.CloseHandle(job) })

	// c is a local, not a named result: `return nil, err` clears a named result
	// before the deferred cleanup below runs.
	c := &winChild{job: job, done: make(chan struct{})}
	childEnds := r.stdio
	if childEnds == nil {
		var parent [3]*os.File
		if parent, childEnds, err = childPipes(); err != nil {
			return nil, err
		}
		c.stdin, c.stdout, c.stderr = parent[0], parent[1], parent[2]
		defer func() {
			if retErr != nil {
				closeAll(c.stdin, c.stdout, c.stderr)
			}
			for _, h := range childEnds {
				_ = windows.CloseHandle(h)
			}
		}()
	}

	caps := securityCapabilities{AppContainerSid: sid}
	al, err := windows.NewProcThreadAttributeList(2)
	if err != nil {
		return nil, err
	}
	defer al.Delete()
	if err := al.Update(procThreadAttributeSecurityCapabilities, unsafe.Pointer(&caps), unsafe.Sizeof(caps)); err != nil {
		return nil, err
	}
	if err := al.Update(procThreadAttributeHandleList, unsafe.Pointer(&childEnds[0]), unsafe.Sizeof(childEnds[0])*uintptr(len(childEnds))); err != nil {
		return nil, err
	}
	si := windows.StartupInfoEx{ProcThreadAttributeList: al.List()}
	si.Cb = uint32(unsafe.Sizeof(si))
	si.Flags = windows.STARTF_USESTDHANDLES
	si.StdInput, si.StdOutput, si.StdErr = childEnds[0], childEnds[1], childEnds[2]

	app, err := windows.UTF16PtrFromString(r.target)
	if err != nil {
		return nil, err
	}
	cmdline, err := windows.UTF16PtrFromString(composeCommandLine(append([]string{r.target}, spec.Argv[1:]...)))
	if err != nil {
		return nil, err
	}
	dir, err := windows.UTF16PtrFromString(spec.Dir)
	if err != nil {
		return nil, err
	}
	block := envBlock(r.env)
	// The process lets the user wait and query the exit code; the thread only wait.
	psa, err := privateProcessSecurity(sid, r.as.user, "0x101000")
	if err != nil {
		return nil, err
	}
	tsa, err := privateProcessSecurity(sid, r.as.user, "0x100000")
	if err != nil {
		return nil, err
	}
	var pi windows.ProcessInformation
	flags := uint32(windows.EXTENDED_STARTUPINFO_PRESENT | windows.CREATE_UNICODE_ENVIRONMENT | windows.CREATE_SUSPENDED)
	if r.as.token != 0 {
		// The caller of the helper has no console of its own to give.
		flags |= windows.CREATE_NO_WINDOW
		err = windows.CreateProcessAsUser(r.as.token, app, cmdline, psa, tsa, true, flags, &block[0], dir, &si.StartupInfo, &pi)
	} else {
		err = windows.CreateProcess(app, cmdline, psa, tsa, true, flags, &block[0], dir, &si.StartupInfo, &pi)
	}
	if err != nil {
		return nil, fmt.Errorf("contained: start the sandbox: %w", err)
	}
	defer windows.CloseHandle(pi.Thread) //nolint:errcheck
	c.process = pi.Process
	if err := assignToJob(job, &c.process, pi.ProcessId); err != nil {
		_ = windows.TerminateProcess(c.process, 1)
		_ = windows.CloseHandle(c.process)
		return nil, err
	}
	if _, err := windows.ResumeThread(pi.Thread); err != nil {
		_ = windows.TerminateJobObject(job, 1)
		_ = windows.CloseHandle(pi.Process)
		return nil, err
	}
	return c, nil
}

// assignToJob places the child in its job. The handle that creating the process
// returned carries the rights the process's own access list gives its creator,
// and that list names the user and the container, so where it does not grant
// the right to assign it the process is opened again with the rights the job
// needs. The error says whether the process is in a job already, which is the
// other reason the system refuses.
func assignToJob(job windows.Handle, process *windows.Handle, pid uint32) error {
	err := windows.AssignProcessToJobObject(job, *process)
	if err == nil {
		return nil
	}
	reopened, oerr := windows.OpenProcess(windows.PROCESS_SET_QUOTA|windows.PROCESS_TERMINATE|windows.SYNCHRONIZE|windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if oerr == nil {
		if err = windows.AssignProcessToJobObject(job, reopened); err == nil {
			_ = windows.CloseHandle(*process)
			*process = reopened
			return nil
		}
		_ = windows.CloseHandle(reopened)
	}
	var inJob int32
	jerr := isProcessInJob(*process, &inJob)
	return fmt.Errorf("contained: place the process in its job: %w (reopened it: %v; already in a job: %v, %v; the helper acts as %s)", err, oerr, inJob != 0, jerr, actingAs())
}

// actingAs names the account and integrity level the calling thread runs as,
// to say with a refusal whose cause is the context the call is made in.
func actingAs() string {
	var tok windows.Token
	if err := windows.OpenThreadToken(windows.CurrentThread(), windows.TOKEN_QUERY, true, &tok); err != nil {
		if err := windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_QUERY, &tok); err != nil {
			return err.Error()
		}
	}
	defer func() { _ = tok.Close() }()
	u, err := tok.GetTokenUser()
	if err != nil {
		return err.Error()
	}
	facts, err := readTokenFacts(tok)
	if err != nil {
		return u.User.Sid.String()
	}
	return fmt.Sprintf("%s at integrity %#x", facts.User, facts.Integrity)
}

var procIsProcessInJob = windows.NewLazySystemDLL("kernel32.dll").NewProc("IsProcessInJob")

func isProcessInJob(process windows.Handle, result *int32) error {
	r, _, err := procIsProcessInJob.Call(uintptr(process), 0, uintptr(unsafe.Pointer(result))) //nolint:gosec // G103: the call fills result
	if r == 0 {
		return err
	}
	return nil
}

// childPipes makes the child's standard streams: the parent's ends as files and
// the child's as inheritable handles.
func childPipes() (parent [3]*os.File, child []windows.Handle, err error) {
	inR, inW, err := pipeEnds(false)
	if err != nil {
		return parent, nil, err
	}
	outR, outW, err := pipeEnds(true)
	if err != nil {
		_ = windows.CloseHandle(inR)
		_ = windows.CloseHandle(inW)
		return parent, nil, err
	}
	errR, errW, err := pipeEnds(true)
	if err != nil {
		for _, h := range []windows.Handle{inR, inW, outR, outW} {
			_ = windows.CloseHandle(h)
		}
		return parent, nil, err
	}
	parent = [3]*os.File{os.NewFile(uintptr(inW), "stdin"), os.NewFile(uintptr(outR), "stdout"), os.NewFile(uintptr(errR), "stderr")}
	return parent, []windows.Handle{inR, outW, errW}, nil
}

// privateProcessSecurity limits the user to userRights on the child's process or thread, owner rights included, so no same-user process can read its memory.
func privateProcessSecurity(ac, user *windows.SID, userRights string) (*windows.SecurityAttributes, error) {
	sddl := "D:P(A;;;;;OW)(A;;GA;;;SY)(A;;GA;;;" + ac.String() + ")(A;;" + userRights + ";;;" + user.String() + ")"
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		return nil, fmt.Errorf("contained: build the process security descriptor: %w", err)
	}
	return &windows.SecurityAttributes{Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})), SecurityDescriptor: sd}, nil
}

// pipeEnds makes a pipe whose child end is inheritable; parentReads says which
// end the child writes. It returns (read, write) handles.
func pipeEnds(parentReads bool) (r, w windows.Handle, err error) {
	sa := windows.SecurityAttributes{Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})), InheritHandle: 1}
	if err = windows.CreatePipe(&r, &w, &sa, 0); err != nil {
		return 0, 0, err
	}
	parent := w
	if parentReads {
		parent = r
	}
	if err = windows.SetHandleInformation(parent, windows.HANDLE_FLAG_INHERIT, 0); err != nil {
		_ = windows.CloseHandle(r)
		_ = windows.CloseHandle(w)
	}
	return r, w, err
}

func createAppContainer(name string) (*windows.SID, error) {
	n, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return nil, err
	}
	// The API writes through these addresses; pinned heap objects cannot move
	// under it the way a growing goroutine stack could.
	out := new(*windows.SID)
	var pin runtime.Pinner
	defer pin.Unpin()
	pin.Pin(n)
	pin.Pin(out)
	hr, _, _ := createProfile.Call(uintptr(unsafe.Pointer(n)), uintptr(unsafe.Pointer(n)), uintptr(unsafe.Pointer(n)), 0, 0, uintptr(unsafe.Pointer(out)))
	if hr == 0 {
		return *out, nil
	}
	if hr != errorAlreadyExists {
		return nil, fmt.Errorf("CreateAppContainerProfile: HRESULT %#x", hr)
	}
	return deriveAppContainerSID(name)
}

// deriveAppContainerSID returns the SID of the AppContainer called name, which
// the name alone determines: a profile need not exist for it.
func deriveAppContainerSID(name string) (*windows.SID, error) {
	n, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return nil, err
	}
	out := new(*windows.SID)
	var pin runtime.Pinner
	defer pin.Unpin()
	pin.Pin(n)
	pin.Pin(out)
	if hr, _, _ := deriveSID.Call(uintptr(unsafe.Pointer(n)), uintptr(unsafe.Pointer(out))); hr != 0 {
		return nil, fmt.Errorf("DeriveAppContainerSidFromAppContainerName: HRESULT %#x", hr)
	}
	return *out, nil
}

func dropAppContainer(name string) {
	if n, err := windows.UTF16PtrFromString(name); err == nil {
		_, _, _ = deleteProfile.Call(uintptr(unsafe.Pointer(n)))
	}
}

// loopbackMu serialises the machine's one loopback exemption list: it is read,
// extended and written back whole, so two runs doing that at once would drop
// each other's entries.
var loopbackMu sync.Mutex

// exemptLoopback lets the AppContainer reach 127.0.0.1, which is blocked for
// every AppContainer by default. The system keeps one list of exempt
// containers, so the list is read, extended and written back under loopbackMu;
// entries of other applications are always kept.
func exemptLoopback(sid *windows.SID, undo *[]func()) error {
	loopbackMu.Lock()
	defer loopbackMu.Unlock()
	list, err := loopbackExempt()
	if err != nil {
		return err
	}
	if err := setLoopbackExempt(append(list, windows.SIDAndAttributes{Sid: sid})); err != nil {
		return err
	}
	*undo = append(*undo, func() {
		loopbackMu.Lock()
		defer loopbackMu.Unlock()
		cur, err := loopbackExempt()
		if err != nil {
			return
		}
		kept := cur[:0]
		for _, e := range cur {
			if !e.Sid.Equals(sid) {
				kept = append(kept, e)
			}
		}
		_ = setLoopbackExempt(kept)
	})
	return nil
}

func loopbackExempt() ([]windows.SIDAndAttributes, error) {
	np, pp := new(uint32), new(*windows.SIDAndAttributes)
	var pin runtime.Pinner
	defer pin.Unpin()
	pin.Pin(np)
	pin.Pin(pp)
	if r, _, _ := netIsoGetConfig.Call(uintptr(unsafe.Pointer(np)), uintptr(unsafe.Pointer(pp))); r != 0 {
		return nil, fmt.Errorf("NetworkIsolationGetAppContainerConfig: error %d", r)
	}
	n, p := *np, *pp
	if p == nil || n == 0 {
		return nil, nil
	}
	// The buffer is never freed (a few bytes per run): a wrong free here corrupted the heap, so each SID is copied out of it instead.
	src := unsafe.Slice(p, n)
	out := make([]windows.SIDAndAttributes, 0, len(src)+1)
	for _, e := range src {
		sid, err := e.Sid.Copy()
		if err != nil {
			return nil, fmt.Errorf("copy an exempt AppContainer SID: %w", err)
		}
		out = append(out, windows.SIDAndAttributes{Sid: sid, Attributes: e.Attributes})
	}
	return out, nil
}

func setLoopbackExempt(list []windows.SIDAndAttributes) error {
	var p *windows.SIDAndAttributes
	if len(list) > 0 {
		p = &list[0]
	}
	r, _, _ := netIsoSetConfig.Call(uintptr(len(list)), uintptr(unsafe.Pointer(p)))
	// The call reads the array and every SID it points to.
	runtime.KeepAlive(list)
	if r != 0 {
		return fmt.Errorf("NetworkIsolationSetAppContainerConfig: error %d", r)
	}
	return nil
}

// containerAccess is the access list entry the AppContainer is given.
func containerAccess(sid *windows.SID, write bool, mode windows.ACCESS_MODE) windows.EXPLICIT_ACCESS {
	perm := uint32(windows.FILE_GENERIC_READ | windows.FILE_GENERIC_EXECUTE)
	if write {
		perm |= windows.FILE_GENERIC_WRITE | windows.DELETE
	}
	return windows.EXPLICIT_ACCESS{
		AccessPermissions: windows.ACCESS_MASK(perm),
		AccessMode:        mode,
		Inheritance:       windows.SUB_CONTAINERS_AND_OBJECTS_INHERIT,
		Trustee: windows.TRUSTEE{
			TrusteeForm:  windows.TRUSTEE_IS_SID,
			TrusteeType:  windows.TRUSTEE_IS_WELL_KNOWN_GROUP,
			TrusteeValue: windows.TrusteeValueFromSID(sid),
		},
	}
}

// changeAccess grants or revokes the AppContainer's access to a directory tree.
func changeAccess(path string, sid *windows.SID, write bool, mode windows.ACCESS_MODE) error {
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return err
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return err
	}
	merged, err := windows.ACLFromEntries([]windows.EXPLICIT_ACCESS{containerAccess(sid, write, mode)}, dacl)
	if err != nil {
		return err
	}
	return windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION, nil, nil, merged, nil)
}

// helperJobSDDL is the access list of the job a run for another account is placed
// in: only the system that makes it may assign to it, query it or end it, so the
// account the run is for cannot open it, and a medium label lets a process
// of the account's own integrity be assigned by the service. The job otherwise
// takes the integrity level of its creator, which is the system's.
const helperJobSDDL = "D:P(A;;GA;;;SY)S:(ML;;NW;;;ME)"

// jobSecurity is the access list of the job, or nil to give it the creator's
// default where the run is the caller's own.
func jobSecurity(forAnother bool) (*windows.SecurityAttributes, error) {
	if !forAnother {
		return nil, nil
	}
	sd, err := windows.SecurityDescriptorFromString(helperJobSDDL)
	if err != nil {
		return nil, fmt.Errorf("contained: build the job's access list: %w", err)
	}
	return &windows.SecurityAttributes{Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})), SecurityDescriptor: sd}, nil
}

// newJob creates the job object that bounds the run and ends it when closed.
func newJob(plan jobPlan, sa *windows.SecurityAttributes) (windows.Handle, error) {
	h, err := windows.CreateJobObject(sa, nil)
	if err != nil {
		return 0, fmt.Errorf("contained: create the job object: %w", err)
	}
	var ext windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION
	ext.BasicLimitInformation.LimitFlags = windows.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
	if plan.ProcessMemory > 0 {
		ext.BasicLimitInformation.LimitFlags |= windows.JOB_OBJECT_LIMIT_PROCESS_MEMORY
		ext.ProcessMemoryLimit = uintptr(plan.ProcessMemory)
	}
	if plan.JobMemory > 0 {
		ext.BasicLimitInformation.LimitFlags |= windows.JOB_OBJECT_LIMIT_JOB_MEMORY
		ext.JobMemoryLimit = uintptr(plan.JobMemory)
	}
	if plan.ActiveProcesses > 0 {
		ext.BasicLimitInformation.LimitFlags |= windows.JOB_OBJECT_LIMIT_ACTIVE_PROCESS
		ext.BasicLimitInformation.ActiveProcessLimit = plan.ActiveProcesses
	}
	ui := windows.JOBOBJECT_BASIC_UI_RESTRICTIONS{UIRestrictionsClass: uiLimits}
	steps := []struct {
		class uint32
		info  unsafe.Pointer
		size  uintptr
	}{
		{windows.JobObjectExtendedLimitInformation, unsafe.Pointer(&ext), unsafe.Sizeof(ext)},
		{windows.JobObjectBasicUIRestrictions, unsafe.Pointer(&ui), unsafe.Sizeof(ui)},
	}
	if plan.CPURate > 0 {
		cpu := cpuRateControl{ControlFlags: jobObjectCPUEnable | jobObjectCPUHardCap, CPURate: plan.CPURate}
		steps = append(steps, struct {
			class uint32
			info  unsafe.Pointer
			size  uintptr
		}{windows.JobObjectCpuRateControlInformation, unsafe.Pointer(&cpu), unsafe.Sizeof(cpu)})
	}
	// The buffers are handed over as bare addresses, so they are pinned for the
	// calls: a goroutine stack that grows would otherwise move them.
	var pin runtime.Pinner
	defer pin.Unpin()
	for _, s := range steps {
		pin.Pin(s.info)
	}
	for _, s := range steps {
		if _, err := windows.SetInformationJobObject(h, s.class, uintptr(s.info), uint32(s.size)); err != nil {
			_ = windows.CloseHandle(h)
			return 0, fmt.Errorf("contained: configure the job object: %w", err)
		}
	}
	return h, nil
}

func (c *winChild) wait() {
	_, _ = windows.WaitForSingleObject(c.process, windows.INFINITE)
	var code uint32
	c.err = windows.GetExitCodeProcess(c.process, &code)
	c.exit = int(code)
	// A run that leaves processes behind does not outlive its job.
	_ = windows.TerminateJobObject(c.job, uint32(code))
	_ = windows.CloseHandle(c.process)
	c.mu.Lock()
	c.over = true
	c.mu.Unlock()
	c.once.Do(c.cleanup)
	close(c.done)
}

func (c *winChild) Stdin() io.WriteCloser { return c.stdin }
func (c *winChild) Stdout() io.Reader     { return c.stdout }
func (c *winChild) Stderr() io.Reader     { return c.stderr }

func (*winChild) Resize(uint16, uint16) error {
	return errors.New("contained: the run has no terminal")
}

// Signal ends the run: Windows has no signals, so any signal terminates the job
// and the exit status is 128 plus its number, as for a signalled Unix process.
func (c *winChild) Signal(sig int) error {
	return c.terminate(uint32(128 + sig)) //nolint:gosec // G115: a small signal number
}

func (c *winChild) Kill() { _ = c.terminate(128 + 9) }

// terminate ends the job unless the run is over, when its closed handle value may name another object.
func (c *winChild) terminate(code uint32) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.over {
		return nil
	}
	return windows.TerminateJobObject(c.job, code)
}

func (c *winChild) Wait() (int, error) {
	<-c.done
	return c.exit, c.err
}
