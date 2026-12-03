package contained

import (
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"syscall"

	"golang.org/x/sys/unix"
)

// runLauncher is the process the helper starts as the user a run is for. By the
// time it runs, the kernel has set its groups, its group and its user; it checks
// that it is who the helper said, resolves and checks the project as that user,
// so the user's own permissions decide what it may open, and builds the sandbox
// unprivileged in a user namespace of its own, as any process of the user could.
// Descriptors 0 to 2 are the run's streams, 3 the socket to the helper and 4 the
// egress connection factory.
func runLauncher(stderr io.Writer) int {
	fc, err := net.FileConn(os.NewFile(3, "helper"))
	if err != nil {
		fmt.Fprintln(stderr, "keylatch sandbox launcher:", err)
		return exitSetupFailed
	}
	conn := fc.(*net.UnixConn)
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
	if err := verifyAccount(lr); err != nil {
		return fail(err)
	}
	spec, err := userSpec(lr)
	if err != nil {
		return fail(err)
	}
	if err := os.Mkdir(lr.RunDir, 0o700); err != nil {
		return fail(fmt.Errorf("the run's directory: %w", err))
	}
	defer func() { _ = os.RemoveAll(lr.RunDir) }()
	self, err := os.Executable()
	if err != nil {
		return fail(err)
	}
	native := &Native{Binary: self}
	child, err := native.StartInherited(spec, Inherited{Stdin: os.Stdin, Stdout: os.Stdout, Stderr: os.Stderr, Egress: os.NewFile(inheritedEgressFD, "egress")})
	if err != nil {
		return fail(err)
	}
	var wmu sync.Mutex
	send := func(ev helperEvent) {
		wmu.Lock()
		defer wmu.Unlock()
		_ = writeFrame(conn, ev, maxFrame)
	}
	send(helperEvent{Started: true})
	go func() {
		// The helper ends the connection when the broker's does: the run ends with it.
		for {
			var ctl helperControl
			if err := readFrame(conn, &ctl, maxFrame); err != nil {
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
		send(helperEvent{Error: werr.Error()})
		return exitSetupFailed
	}
	send(helperEvent{Exit: &code})
	return 0
}

// verifyAccount fails unless this process is the account the helper started it
// as: all three of its user ids, all three of its group ids and its groups.
func verifyAccount(lr launchRequest) error {
	ru, eu, su := unix.Getresuid()
	rg, eg, sg := unix.Getresgid()
	for _, id := range []int{ru, eu, su} {
		if uint32(id) != lr.UID { //nolint:gosec // G115: ids fit
			return fmt.Errorf("the launcher runs as uid %d, not the %d it was started for", id, lr.UID)
		}
	}
	for _, id := range []int{rg, eg, sg} {
		if uint32(id) != lr.GID { //nolint:gosec // G115: ids fit
			return fmt.Errorf("the launcher runs as gid %d, not the %d it was started for", id, lr.GID)
		}
	}
	groups, err := os.Getgroups()
	if err != nil {
		return err
	}
	have := make([]uint32, len(groups))
	for i, g := range groups {
		have[i] = uint32(g) //nolint:gosec // G115: ids fit
	}
	want := slices.Clone(lr.Groups)
	slices.Sort(have)
	slices.Sort(want)
	if !slices.Equal(have, want) {
		return fmt.Errorf("the launcher's groups are %v, not the %v it was started with", have, want)
	}
	return nil
}

// userSpec resolves the paths of the spec as the user, whose own permissions
// decide what exists for it, and refuses anything of the broker's and a project
// the user does not own.
func userSpec(lr launchRequest) (Spec, error) {
	spec := lr.Spec
	project, err := filepath.EvalSymlinks(spec.Project)
	if err != nil {
		return spec, fmt.Errorf("working directory: %w", err)
	}
	if msg := refuseBrokerState(project); msg != "" {
		return spec, errors.New(msg)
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
	var readOnly []string
	for _, p := range spec.ReadOnly {
		real, err := filepath.EvalSymlinks(p)
		if err != nil {
			continue
		}
		if msg := refuseBrokerState(real); msg != "" {
			return spec, errors.New(msg)
		}
		readOnly = append(readOnly, real)
	}
	spec.ReadOnly = readOnly
	spec.RootDir, spec.EgressDir, spec.EgressFD = lr.RunDir, "", inheritedEgressFD
	return spec, nil
}
