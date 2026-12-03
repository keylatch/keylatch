//go:build darwin || linux

package contained

import (
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"sync"
	"syscall"
)

// runLauncher is the process the helper starts as the user a run is for. By the
// time it runs, the system has set its groups, its group and its user; it checks
// that it is who the helper said, resolves and checks the project as that user,
// so the user's own permissions decide what it may open, and builds the sandbox
// unprivileged, as any process of the user could. Descriptors 0 to 2 are the
// run's streams and 3 the socket to the helper.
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
	child, err := startInherited(spec)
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
	if msg := refuseDenied(project, spec.Deny); msg != "" {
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
		if msg := refuseDenied(real, spec.Deny); msg != "" {
			return spec, errors.New(msg)
		}
		readOnly = append(readOnly, real)
	}
	spec.ReadOnly = readOnly
	spec.RootDir, spec.EgressDir, spec.EgressFD = lr.RunDir, "", launchEgressFD
	return spec, nil
}

// refuseDenied names why a resolved path reaches a path the broker said no run
// may mount, as that path resolves too: a project or a cache that is a link to
// ~/.ssh is ~/.ssh.
func refuseDenied(path string, deny []string) string {
	for _, d := range deny {
		if d == "" {
			continue
		}
		real, err := filepath.EvalSymlinks(d)
		if err != nil {
			real = filepath.Clean(d)
		}
		if within(path, real) || within(real, path) {
			return fmt.Sprintf("%s is not available to contained runs (it reaches %s)", path, d)
		}
	}
	return ""
}
