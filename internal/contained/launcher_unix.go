//go:build darwin || linux

package contained

import (
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"sync"
	"syscall"
	"time"

	"github.com/keylatch/keylatch/internal/redactor"
)

// runLauncher is the process the helper starts as the user a run is for. By the
// time it runs, the system has set its groups, its group and its user; it checks
// that it is who the helper said, resolves and checks the project as that user,
// so the user's own permissions decide what it may open, and builds the sandbox
// unprivileged, as any process of the user could. Descriptors 0 to 2 are the
// run's streams and 3 the socket to the helper.
func runLauncher(stderr io.Writer) int {
	// The socket to the helper is not the command's: it is closed on exec, and
	// the descriptor it came in on is closed at once, not when a finalizer runs.
	syscall.CloseOnExec(3)
	inherited := os.NewFile(3, "helper")
	fc, err := net.FileConn(inherited)
	_ = inherited.Close()
	if err != nil {
		fmt.Fprintln(stderr, "keylatch sandbox launcher:", err)
		return exitSetupFailed
	}
	return serveLauncher(fc.(*net.UnixConn), stderr, hostLauncher)
}

// launcherSteps are what the launcher does to the host, which a test replaces.
type launcherSteps struct {
	verify   func(launchRequest) error
	userSpec func(launchRequest) (Spec, error)
	start    func(Spec) (Child, error)
	deny     func() error
}

var hostLauncher = launcherSteps{verify: verifyAccount, userSpec: userSpec, start: startInherited, deny: denyDebugging}

// serveLauncher runs one launch on the helper's connection and returns the
// launcher's exit status.
func serveLauncher(conn *net.UnixConn, stderr io.Writer, steps launcherSteps) int {
	defer func() { _ = conn.Close() }()
	var lr launchRequest
	if err := readFrame(conn, &lr, maxStartFrame); err != nil {
		fmt.Fprintln(stderr, "keylatch sandbox launcher:", err)
		return exitSetupFailed
	}
	fail := func(err error) int {
		_ = writeFrame(conn, helperEvent{Error: err.Error()}, maxFrame)
		return exitSetupFailed
	}
	if err := steps.verify(lr); err != nil {
		return fail(err)
	}
	spec, err := steps.userSpec(lr)
	if err != nil {
		return fail(err)
	}
	if err := os.Mkdir(lr.RunDir, 0o700); err != nil {
		return fail(fmt.Errorf("the run's directory: %w", err))
	}
	defer func() { _ = os.RemoveAll(lr.RunDir) }()
	// The scan looks at what the run changes, so the project is recorded first.
	// This process is the user: what it cannot read, it says it could not.
	before, why := prepareScan(lr.ScanFollows, spec.Project)
	child, err := steps.start(spec)
	if err != nil {
		return fail(err)
	}
	var wmu sync.Mutex
	send := func(ev helperEvent) error {
		wmu.Lock()
		defer wmu.Unlock()
		return writeFrame(conn, ev, maxEventFrame)
	}
	if err := send(helperEvent{Started: true}); err != nil {
		child.Kill()
		return exitSetupFailed
	}
	plans := make(chan *redactor.LeadPlan, 1)
	go func() {
		// What the scan is given arrives from here on, and this process makes itself
		// undebuggable first: the account it runs as may not read its memory. Where
		// that cannot be done the plan is not read, and the scan says so.
		secured := steps.deny() == nil
		// The helper ends the connection when the broker's does: the run ends with it.
		for {
			var ctl helperControl
			if err := readFrame(conn, &ctl, maxStartFrame); err != nil {
				child.Kill()
				return
			}
			if ctl.Signal != 0 {
				_ = child.Signal(ctl.Signal)
			}
			if ctl.Scan != nil && secured && ctl.Scan.Valid() == nil {
				select {
				case plans <- ctl.Scan:
				default:
				}
			}
		}
	}()
	code, werr := child.Wait()
	if werr != nil {
		_ = send(helperEvent{Error: werr.Error()})
		return exitSetupFailed
	}
	if lr.ScanFollows {
		var plan *redactor.LeadPlan
		select {
		case plan = <-plans:
		case <-time.After(scanPlanWait):
		}
		// A report that cannot be sent is not left unsaid: the broker is told the
		// scan did not finish, and a launcher that cannot say even that ends
		// without an exit, which the broker does not take for a clean run.
		rep := finishScan(true, plan, before, why)
		if send(helperEvent{Scan: rep}) != nil && send(helperEvent{Scan: &redactor.LeadReport{Incomplete: true}}) != nil {
			return exitSetupFailed
		}
	}
	if send(helperEvent{Exit: &code}) != nil {
		return exitSetupFailed
	}
	return 0
}

// scanPlanWait is how long a launcher waits at the end of a run for the plan of
// the scan, which the helper sends as soon as the run has started.
var scanPlanWait = 10 * time.Second

// userSpec resolves the paths of the spec as the user, whose own permissions
// decide what exists for it, and refuses anything of the broker's, anything that
// reaches the user's credentials and a project the user does not own. The
// credential directories and the caches come from the account's home, which the
// helper read from the account database: a request names neither, and can only
// add paths to refuse. Paths are compared by what they are on the disk (the
// device and inode of each of them and of everything above them), not by how they
// are spelled, so a link, a bind mount, another case on a volume that ignores it
// or a firmlink reaches the same answer.
func userSpec(lr launchRequest) (Spec, error) {
	spec := lr.Spec
	if len(spec.ReadWrite) > 0 || spec.Home != "" {
		return spec, errors.New("a run started by the broker mounts no extra writable path and no home of its own")
	}
	forbidden := slices.Concat(CredentialDirs(lr.Home), brokerStateRoots(), spec.Deny)
	project, err := filepath.EvalSymlinks(spec.Project)
	if err != nil && runtime.GOOS == "linux" && (within(spec.Project, "/tmp") || within(spec.Project, "/var/tmp")) {
		return spec, fmt.Errorf("%s is under /tmp, which a run started by the broker does not see (the helper's /tmp is its own); use a project under /home", spec.Project)
	}
	if err != nil {
		return spec, fmt.Errorf("working directory: %w", err)
	}
	for _, p := range []string{spec.Project, project} {
		if msg := refuseReaching(p, forbidden); msg != "" {
			return spec, errors.New(msg)
		}
	}
	info, err := os.Stat(project)
	if err != nil || !info.IsDir() || project == "/" {
		return spec, fmt.Errorf("%s cannot be the project of a contained run", project)
	}
	if st, ok := info.Sys().(*syscall.Stat_t); !ok || st.Uid != lr.UID {
		return spec, fmt.Errorf("%s is not owned by you, and a contained run mounts only a project its user owns", project)
	}
	if spec.Dir == "" || spec.Dir == spec.Project {
		spec.Dir = project
	}
	spec.Project = project
	spec.ProjectDev, spec.ProjectIno = FileIdentity(project)
	caches := map[string]bool{}
	for _, c := range ToolchainCaches(lr.Home) {
		caches[c] = true
	}
	var readOnly []string
	for _, p := range spec.ReadOnly {
		if !caches[filepath.Clean(p)] {
			return spec, fmt.Errorf("%s is not one of the toolchain caches, which are all a run started by the broker mounts read-only", p)
		}
		real, err := filepath.EvalSymlinks(p)
		if err != nil {
			continue
		}
		for _, q := range []string{p, real} {
			if msg := refuseReaching(q, forbidden); msg != "" {
				return spec, errors.New(msg)
			}
		}
		readOnly = append(readOnly, real)
	}
	spec.ReadOnly = readOnly
	spec.RootDir, spec.EgressDir, spec.EgressFD = lr.RunDir, "", launchEgressFD
	return spec, nil
}

// fileID is what a file is on the disk.
type fileID struct{ dev, ino uint64 }

func idOf(path string) (fileID, bool) {
	info, err := os.Stat(path)
	if err != nil {
		return fileID{}, false
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return fileID{}, false
	}
	return fileID{uint64(st.Dev), uint64(st.Ino)}, true //nolint:gosec // G115: a device and an inode number, widened or kept
}

// lineage is the identity of path and of every directory above it that can be
// opened, as the process that asks sees them.
func lineage(path string) map[fileID]bool {
	out := map[fileID]bool{}
	for p := filepath.Clean(path); ; p = filepath.Dir(p) {
		if id, ok := idOf(p); ok {
			out[id] = true
		}
		if p == filepath.Dir(p) {
			return out
		}
	}
}

// refuseReaching names why path is, holds or lies below one of the forbidden
// paths. A forbidden path that cannot be opened by the caller is still compared
// as written and as it resolves; one that can is compared by identity.
func refuseReaching(path string, forbidden []string) string {
	own, hasOwn := idOf(path)
	above := lineage(path)
	for _, f := range forbidden {
		if f == "" {
			continue
		}
		clean := filepath.Clean(f)
		real, err := filepath.EvalSymlinks(f)
		if err != nil {
			real = clean
		}
		reached := within(path, real) || within(real, path) || within(path, clean) || within(clean, path)
		if !reached {
			if id, ok := idOf(real); ok {
				reached = above[id] || (hasOwn && lineage(real)[own])
			}
		}
		if reached {
			return fmt.Sprintf("%s is not available to contained runs (it reaches %s)", path, f)
		}
	}
	return ""
}
