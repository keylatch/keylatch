//go:build darwin || linux

package contained

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"github.com/keylatch/keylatch/internal/paths"
	"github.com/keylatch/keylatch/internal/redactor"
)

const (
	// HelperArg0 is the name the keylatch binary runs under as the sandbox
	// helper: socket-activated, root with the privilege to switch accounts and
	// none other that a run needs, one process serving every run of the host.
	HelperArg0 = "keylatch-sandbox-helper"
	// LaunchArg0 is the name it runs under as the launcher the helper starts as
	// the user a run is for, which builds that run's sandbox unprivileged.
	LaunchArg0 = "keylatch-sandbox-launch"

	// maxHelperRuns and maxRunsPerUID bound the sandboxes at once, in all and
	// for one account.
	maxHelperRuns = 64
	maxRunsPerUID = 8

	// exitSetupFailed is the status of a helper or launcher that could not start.
	exitSetupFailed = 125
)

// helperRequestTimeout bounds how long a connection may take to send its
// request; tests shorten it.
var helperRequestTimeout = 10 * time.Second

// brokerStateRoots are the directories no run mounts; tests replace it.
var brokerStateRoots = paths.BrokerStateRoots

// account is what the account database says about the user a run is for.
type account struct {
	UID, GID uint32
	Groups   []uint32
	Home     string
}

// launcherProc is a launcher the helper started as the user: the helper's end
// of the socket it talks to it on, a way to end it and its exit.
type launcherProc struct {
	conn *net.UnixConn
	kill func()
	done <-chan struct{}
}

// helper serves sandbox requests from the broker. It holds no key and opens
// nothing of the broker's. For each request it reads which user the run is for
// from the user's own connection, which the broker passes along, starts a
// launcher as that user and relays between the launcher and the broker.
type helper struct {
	// peer returns the uid of the process on the other end of conn.
	peer func(*net.UnixConn) (uint32, error)
	// allowed is the one uid whose requests are served.
	allowed uint32
	// identify returns the uid of the process on the other end of a connection
	// the broker passed along.
	identify func(*os.File) (uint32, error)
	// acceptable returns why a run may not start as uid, "" when it may.
	acceptable func(uid uint32) string
	// lookup returns the account database's account for uid.
	lookup func(uid uint32) (account, error)
	// spawn starts the launcher as the account, with the run's streams as its own
	// and the extra descriptors of the start request as descriptors 4 and up.
	spawn func(lr launchRequest, std [3]*os.File, extra []*os.File) (*launcherProc, error)
	// runRoot is where each run's directory is made.
	runRoot string

	log io.Writer

	maxRuns, maxPerUID int
	mu                 sync.Mutex
	total              int
	perUID             map[uint32]int
}

func peerUID(c *net.UnixConn) (uint32, error) {
	raw, err := c.SyscallConn()
	if err != nil {
		return 0, err
	}
	var uid uint32
	var serr error
	if err := raw.Control(func(fd uintptr) {
		uid, _, serr = socketPeerCred(int(fd)) //nolint:gosec // G115: a descriptor fits in int
	}); err != nil {
		return 0, err
	}
	return uid, serr
}

// errNotAccepted is why a descriptor the broker passed as the caller is refused.
var errNotAccepted = errors.New("the descriptor is not a connection the broker accepted on its own socket")

// callerIdentifier returns the identify function that takes a caller from a
// descriptor only when it is a connection accepted on the broker's socket at
// bound. The kernel names the peer of the descriptor's other end, so what is
// checked is whose connection it is: a client-side socket connected to any other
// service (a display server, a session bus) names that service's owner, and
// would otherwise turn the broker's word into a run as that user. The socket
// must be a stream that is not listening, bound to the broker's path, and its
// peer a real process.
func callerIdentifier(bound string) func(*os.File) (uint32, error) {
	return func(f *os.File) (uint32, error) {
		raw, err := f.SyscallConn()
		if err != nil {
			return 0, err
		}
		var uid uint32
		var serr error
		if err := raw.Control(func(fd uintptr) { uid, serr = acceptedPeerUID(int(fd), bound) }); err != nil { //nolint:gosec // G115: a descriptor fits in int
			return 0, err
		}
		return uid, serr
	}
}

func acceptedPeerUID(fd int, bound string) (uint32, error) {
	if t, err := unix.GetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_TYPE); err != nil || t != unix.SOCK_STREAM {
		return 0, fmt.Errorf("%w: not a stream socket", errNotAccepted)
	}
	// A listening socket has no peer. The option that says so is read on Linux;
	// macOS reports it set on an accepted connection too, so there the missing
	// peer is the proof, here and in the peer's credentials below.
	if runtime.GOOS == "linux" {
		if l, err := unix.GetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_ACCEPTCONN); err != nil || l != 0 {
			return 0, fmt.Errorf("%w: it is listening", errNotAccepted)
		}
	}
	if _, err := unix.Getpeername(fd); err != nil {
		return 0, fmt.Errorf("%w: it has no peer: %v", errNotAccepted, err)
	}
	sa, err := unix.Getsockname(fd)
	if err != nil {
		return 0, err
	}
	if un, ok := sa.(*unix.SockaddrUnix); !ok || un.Name != bound {
		name := "no unix address"
		if ok {
			name = fmt.Sprintf("%q", un.Name)
		}
		return 0, fmt.Errorf("%w: it is bound to %s, not to %s", errNotAccepted, name, bound)
	}
	uid, pid, err := socketPeerCred(fd)
	if err != nil {
		return 0, err
	}
	if pid <= 0 {
		return 0, fmt.Errorf("%w: its peer is no process", errNotAccepted)
	}
	return uid, nil
}

// serve accepts connections until l is closed. An error to accept a connection
// other than the listener's closing does not end it.
func (h *helper) serve(l net.Listener) {
	for {
		c, err := l.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			h.logf("accept: %v", err)
			time.Sleep(100 * time.Millisecond)
			continue
		}
		uc, ok := c.(*net.UnixConn)
		if !ok {
			_ = c.Close()
			continue
		}
		go h.handle(uc)
	}
}

func (h *helper) logf(format string, a ...any) {
	if h.log != nil {
		fmt.Fprintf(h.log, "keylatch sandbox helper: "+format+"\n", a...)
	}
}

func (h *helper) handle(conn *net.UnixConn) {
	defer func() { _ = conn.Close() }()
	uid, err := h.peer(conn)
	if err != nil || uid != h.allowed {
		h.logf("refused a connection from uid %d (%v)", uid, err)
		return
	}
	_ = conn.SetReadDeadline(time.Now().Add(helperRequestTimeout))
	req, files, err := readRequest(conn)
	_ = conn.SetReadDeadline(time.Time{})
	defer func() {
		for _, f := range files {
			_ = f.Close()
		}
	}()
	reply := func(ev helperEvent) error { return writeFrame(conn, ev, maxEventFrame) }
	if err != nil {
		h.logf("refused a malformed request: %v", err)
		var ve errVersion
		if errors.As(err, &ve) {
			_ = reply(helperEvent{Error: ve.Error()})
		} else {
			_ = reply(helperEvent{Error: "malformed request: " + err.Error()})
		}
		return
	}
	if req.Op != opStart {
		_ = reply(helperEvent{Error: "unknown operation"})
		return
	}
	h.run(conn, req, files, reply)
}

// acceptableUID is the policy for who a run may be started as: an ordinary user
// account of the range the broker serves, never root, never the broker's own
// account and never a system account.
func (h *helper) acceptableUID(uid uint32) string {
	switch {
	case uid == 0:
		return "a contained run is never started as root"
	case uid == h.allowed:
		return "a contained run is never started as the broker's own account"
	case uid < MinUserUID || uid > MaxUserUID:
		return fmt.Sprintf("uid %d is not a user account the broker serves", uid)
	}
	return ""
}

// maxDarwinGroups is NGROUPS_MAX on macOS: a longer list is refused.
const maxDarwinGroups = 16

// accountOf reads the account database: the primary group and the groups of uid.
func accountOf(uid uint32) (account, error) {
	u, err := user.LookupId(strconv.FormatUint(uint64(uid), 10))
	if err != nil {
		return account{}, err
	}
	gid, err := strconv.ParseUint(u.Gid, 10, 32)
	if err != nil {
		return account{}, err
	}
	ids, err := u.GroupIds()
	if err != nil {
		return account{}, err
	}
	if !filepath.IsAbs(u.HomeDir) {
		return account{}, fmt.Errorf("the account has no absolute home directory (%q)", u.HomeDir)
	}
	a := account{UID: uid, GID: uint32(gid), Home: u.HomeDir} //nolint:gosec // G115: bounded by ParseUint
	// The primary group leads: macOS keeps the effective group in the first slot
	// of the list, and setting the group overwrites whatever was put there.
	a.Groups = []uint32{a.GID}
	for _, g := range ids {
		n, err := strconv.ParseUint(g, 10, 32)
		if err != nil {
			return account{}, err
		}
		if id := uint32(n); !slices.Contains(a.Groups, id) { //nolint:gosec // G115: bounded by ParseUint
			a.Groups = append(a.Groups, id)
		}
	}
	if runtime.GOOS == "darwin" && len(a.Groups) > maxDarwinGroups {
		a.Groups = a.Groups[:maxDarwinGroups]
	}
	return a, nil
}

// admit counts a run of uid in and returns what releases it, or a reason when
// too many are under way.
func (h *helper) admit(uid uint32) (release func(), why string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.perUID == nil {
		h.perUID = map[uint32]int{}
	}
	if h.total >= h.maxRuns {
		return nil, "too many runs at once"
	}
	if h.perUID[uid] >= h.maxPerUID {
		return nil, fmt.Sprintf("uid %d already has %d runs", uid, h.maxPerUID)
	}
	h.total++
	h.perUID[uid]++
	return func() {
		h.mu.Lock()
		defer h.mu.Unlock()
		h.total--
		if h.perUID[uid]--; h.perUID[uid] == 0 {
			delete(h.perUID, uid)
		}
	}, ""
}

// run starts the sandbox the request describes as the user whose connection
// came with it, and holds it for as long as the broker's connection lasts.
func (h *helper) run(conn *net.UnixConn, req helperRequest, files []*os.File, reply func(helperEvent) error) {
	fail := func(msg string) { _ = reply(helperEvent{Error: msg}) }
	if req.Spec == nil || len(files) != startFDs {
		fail("a start request carries a spec and its descriptors")
		return
	}
	spec := *req.Spec
	if spec.RootDir != "" || spec.EgressDir != "" || spec.EgressFD != 0 || spec.ProxyListener != nil || spec.ProjectIno != 0 {
		fail("the helper chooses the root, the egress and the identity of a run")
		return
	}
	if len(spec.ReadWrite) > 0 || spec.Home != "" {
		fail("the helper mounts no extra writable path and no home of a request's choosing")
		return
	}
	if msg := refuseBrokerPaths(spec); msg != "" {
		h.logf("refused a run: %s", msg)
		fail(msg)
		return
	}
	// The plan does not go to the launcher with the request: it is sent once the
	// run is under way (see relay).
	plan := spec.Scan
	spec.Scan = nil
	if plan != nil {
		if err := plan.Valid(); err != nil {
			fail("the scan of the project: " + err.Error())
			return
		}
	}
	uid, err := h.identify(files[startFDs-1])
	_ = files[startFDs-1].Close()
	if err != nil {
		h.logf("could not identify the caller: %v", err)
		fail("could not read who the run is for from its connection: " + err.Error())
		return
	}
	if why := h.acceptable(uid); why != "" {
		h.logf("refused a run for uid %d: %s", uid, why)
		fail(why)
		return
	}
	acct, err := h.lookup(uid)
	if err != nil {
		fail(fmt.Sprintf("the account database has no account for uid %d: %v", uid, err))
		return
	}
	release, why := h.admit(uid)
	if why != "" {
		fail(why)
		return
	}
	defer release()

	var token [8]byte
	_, _ = rand.Read(token[:])
	runDir := filepath.Join(h.runRoot, "klr-"+hex.EncodeToString(token[:]))
	// RemoveAll never follows a link. The directory is the user's, made by the
	// launcher, and empty once the sandbox is gone: the root is built inside the
	// sandbox's mount namespace.
	defer func() { _ = os.RemoveAll(runDir) }()
	lp, err := h.spawn(launchRequest{Spec: spec, UID: acct.UID, GID: acct.GID, Groups: acct.Groups, RunDir: runDir, Home: acct.Home, ScanFollows: plan != nil}, [3]*os.File{files[0], files[1], files[2]}, files[3:startFDs-1])
	if err != nil {
		h.logf("could not start the launcher for uid %d: %v (%s)", acct.UID, err, processFacts())
		fail("could not start the sandbox's launcher: " + err.Error() + " (" + processFacts() + ")")
		return
	}
	// The launcher holds the descriptors now; the helper keeps none of them.
	for _, f := range files[:startFDs-1] {
		_ = f.Close()
	}
	h.relay(conn, lp, reply, plan)
}

// relay passes the launcher's events to the broker and the broker's controls to
// the launcher, and ends the launcher when the broker's connection ends.
func (h *helper) relay(conn *net.UnixConn, lp *launcherProc, reply func(helperEvent) error, plan *redactor.LeadPlan) {
	var final atomic.Bool
	var wmu sync.Mutex
	toLauncher := func(ctl helperControl) error {
		wmu.Lock()
		defer wmu.Unlock()
		return writeFrame(lp.conn, ctl, maxStartFrame)
	}
	events := make(chan struct{})
	go func() {
		defer close(events)
		for {
			var ev helperEvent
			if err := readFrame(lp.conn, &ev, maxEventFrame); err != nil {
				return
			}
			_ = reply(ev)
			if ev.Started && plan != nil {
				_ = toLauncher(helperControl{Scan: plan})
			}
			if ev.Exit != nil || ev.Error != "" {
				final.Store(true)
				return
			}
		}
	}()
	go func() {
		for {
			var ctl helperControl
			if err := readFrame(conn, &ctl, maxFrame); err != nil {
				lp.kill()
				return
			}
			if ctl.Signal != 0 {
				_ = toLauncher(ctl)
			}
		}
	}()
	<-lp.done
	<-events
	_ = lp.conn.Close()
	if !final.Load() {
		_ = reply(helperEvent{Error: "the sandbox's launcher ended without a result"})
	}
}

// launcherGrace is how long a launcher has to end its sandbox itself before it
// is killed.
const launcherGrace = 3 * time.Second

// killLauncher returns what ends the launcher and its sandbox: the launcher is
// told to end the sandbox by closing its connection, and is killed with its
// process group only if it does not exit in time. Killing it at once would leave
// a sandbox that has a group of its own behind, and signal a group whose leader
// has been reaped, which the system may have given to another process.
func killLauncher(conn *net.UnixConn, pid int, done <-chan struct{}) func() {
	return func() {
		_ = conn.Close()
		go func() {
			select {
			case <-done:
			case <-time.After(launcherGrace):
				_ = syscall.Kill(-pid, syscall.SIGKILL)
			}
		}()
	}
}

// spawnLauncher starts the launcher as the account: the keylatch binary under
// the launcher's name, with the run's streams as its own, a socket to the helper
// as descriptor 3 and the request's other descriptors after it. The system sets
// the credentials between fork and exec, groups first, then the group, then the
// user, and the launcher checks it became who it was told.
func spawnLauncher(self string) func(launchRequest, [3]*os.File, []*os.File) (*launcherProc, error) {
	return func(lr launchRequest, std [3]*os.File, extra []*os.File) (*launcherProc, error) {
		pair, err := socketPair()
		if err != nil {
			return nil, err
		}
		mine, theirs := os.NewFile(uintptr(pair[0]), "launcher"), os.NewFile(uintptr(pair[1]), "launcher") //nolint:gosec // G115: descriptors fit in uintptr
		defer func() { _ = theirs.Close() }()
		cmd := exec.Command(self)
		cmd.Args = []string{LaunchArg0}
		cmd.Env = []string{}
		cmd.Dir = "/"
		cmd.Stdin, cmd.Stdout, cmd.Stderr = std[0], std[1], std[2]
		cmd.ExtraFiles = append([]*os.File{theirs}, extra...)
		cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
		if lr.UID != uint32(os.Getuid()) || lr.GID != uint32(os.Getgid()) { //nolint:gosec // G115: ids fit
			cmd.SysProcAttr.Credential = &syscall.Credential{Uid: lr.UID, Gid: lr.GID, Groups: lr.Groups}
		}
		if err := cmd.Start(); err != nil {
			_ = mine.Close()
			return nil, err
		}
		conn, err := net.FileConn(mine)
		_ = mine.Close()
		if err != nil {
			_ = cmd.Process.Kill()
			_, _ = cmd.Process.Wait()
			return nil, err
		}
		uc := conn.(*net.UnixConn)
		pid := cmd.Process.Pid
		done := make(chan struct{})
		go func() {
			_ = cmd.Wait()
			close(done)
		}()
		if err := writeFrame(uc, lr, maxStartFrame); err != nil {
			_ = syscall.Kill(-pid, syscall.SIGKILL)
			<-done
			_ = uc.Close()
			return nil, err
		}
		return &launcherProc{conn: uc, done: done, kill: killLauncher(uc, pid, done)}, nil
	}
}

// refuseBrokerPaths names why a spec asks to mount what is the broker's.
func refuseBrokerPaths(spec Spec) string {
	list := append([]string{spec.Project, spec.Dir, spec.Home}, spec.ReadOnly...)
	list = append(list, spec.ReadWrite...)
	for _, p := range list {
		if p == "" {
			continue
		}
		if msg := refuseBrokerState(p); msg != "" {
			return msg
		}
	}
	return ""
}

// RunHelper serves the sandbox socket the service manager activated until it is
// closed. It takes requests only from the broker's account.
func RunHelper(stderr io.Writer) int {
	if err := prepareHelper(); err != nil {
		fmt.Fprintf(stderr, "keylatch sandbox helper: refusing to serve: %v\n", err)
		return exitSetupFailed
	}
	u, err := user.Lookup(paths.BrokerUser)
	if err != nil {
		fmt.Fprintf(stderr, "keylatch sandbox helper: the %s account: %v\n", paths.BrokerUser, err)
		return exitSetupFailed
	}
	allowed, err := strconv.ParseUint(u.Uid, 10, 32)
	if err != nil {
		fmt.Fprintf(stderr, "keylatch sandbox helper: the %s account's uid: %v\n", paths.BrokerUser, err)
		return exitSetupFailed
	}
	self, err := os.Executable()
	if err != nil {
		fmt.Fprintf(stderr, "keylatch sandbox helper: %v\n", err)
		return exitSetupFailed
	}
	// The helper is root and starts the launcher as the user it serves from this
	// same program: it serves only while nobody but root could have replaced it.
	if runtime.GOOS == "darwin" {
		if err := VerifyRootOwned(self, "/", 0); err != nil {
			fmt.Fprintf(stderr, "keylatch sandbox helper: refusing to serve: %v\n", err)
			return exitSetupFailed
		}
	}
	l, err := activatedSocket()
	if err != nil {
		fmt.Fprintf(stderr, "keylatch sandbox helper: %v\n", err)
		return exitSetupFailed
	}
	h := &helper{
		peer: peerUID, allowed: uint32(allowed), //nolint:gosec // G115: bounded by ParseUint
		identify: callerIdentifier(BrokerSocket), lookup: accountOf, spawn: spawnLauncher(self),
		runRoot: helperRunRoot(), log: stderr, maxRuns: maxHelperRuns, maxPerUID: maxRunsPerUID,
	}
	h.acceptable = h.acceptableUID
	h.serve(l)
	return 0
}

// refuseBrokerState is the helper's and the launcher's line behind the broker's
// own checks: no run mounts the broker's state, its credential, a directory that
// holds them or anything below one, however the path is spelled.
func refuseBrokerState(path string) string {
	clean := filepath.Clean(path)
	real, err := filepath.EvalSymlinks(path)
	if err != nil {
		real = clean
	}
	for _, root := range brokerStateRoots() {
		for _, p := range []string{real, clean} {
			if within(p, root) || within(root, p) {
				return fmt.Sprintf("%s is the broker's state or holds it, and no sandbox mounts it", path)
			}
		}
	}
	return ""
}

// within reports whether path is dir or below it.
func within(path, dir string) bool {
	rel, err := filepath.Rel(dir, path)
	return err == nil && rel != ".." && !strings.HasPrefix(rel, "../")
}
