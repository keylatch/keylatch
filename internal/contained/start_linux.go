package contained

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"runtime"
	"sync"
	"syscall"
)

// Native starts children with Go-native namespaces, Landlock and seccomp. It
// needs no helper beyond the keylatch binary itself.
type Native struct {
	// Binary is the keylatch executable that is re-executed as the helper. It
	// must call MaybeRun first thing in main.
	Binary string
	// Cgroups places each run in its own cgroup v2 leaf under the cgroup of
	// the calling process. A host that does not delegate one still runs, and
	// the audit trail records that the limits were not applied.
	Cgroups bool
}

const namespaceFlags = syscall.CLONE_NEWUSER | syscall.CLONE_NEWNS | syscall.CLONE_NEWPID | syscall.CLONE_NEWIPC |
	syscall.CLONE_NEWUTS | syscall.CLONE_NEWNET | syscall.CLONE_NEWCGROUP

type child struct {
	cmd    *exec.Cmd
	cg     *cgroup
	stdin  io.WriteCloser
	stdout io.Reader
	stderr io.Reader
	master *os.File
	done   chan struct{}
	exit   int
	err    error
	once   sync.Once
}

// inheritedEgressFD is where an inherited connection factory appears in the
// sandbox's init: after the descriptor that carries the configuration.
const inheritedEgressFD = 4

// Inherited are the descriptors of a run whose streams and egress were made by
// another process, which the launcher hands to the sandbox as they are. The
// caller keeps ownership and closes them once Start has returned.
type Inherited struct {
	Stdin, Stdout, Stderr *os.File
	// Egress is the connection factory; the spec names it by EgressFD.
	Egress *os.File
}

// Start launches spec in a new sandbox.
func (n *Native) Start(spec Spec) (Child, error) { return n.start(spec, nil) }

// StartInherited launches spec in a new sandbox with the streams and the
// egress factory the caller already holds. The spec's EgressFD must be 4. A run
// with a terminal gets the terminal as its controlling one from Stdin.
func (n *Native) StartInherited(spec Spec, in Inherited) (Child, error) {
	if spec.EgressFD != inheritedEgressFD {
		return nil, fmt.Errorf("contained: an inherited egress is descriptor %d in the sandbox", inheritedEgressFD)
	}
	if in.Stdin == nil || in.Stdout == nil || in.Stderr == nil || in.Egress == nil {
		return nil, errors.New("contained: an inherited run needs its streams and its egress")
	}
	return n.start(spec, &in)
}

func (n *Native) start(spec Spec, in *Inherited) (_ Child, retErr error) {
	if err := spec.Validate(); err != nil {
		return nil, err
	}
	if n.Binary == "" {
		return nil, errors.New("contained: no helper binary is configured")
	}
	cfg, err := json.Marshal(initConfig{Spec: spec, Helper: n.Binary})
	if err != nil {
		return nil, err
	}
	defer func() {
		if retErr != nil {
			clear(cfg)
		}
	}()

	c := &child{done: make(chan struct{})}
	cmd := exec.Command(n.Binary)
	cmd.Args = []string{InitArg0}
	cmd.Env = []string{}
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Cloneflags:  namespaceFlags,
		UidMappings: []syscall.SysProcIDMap{{ContainerID: 0, HostID: os.Getuid(), Size: 1}},
		GidMappings: []syscall.SysProcIDMap{{ContainerID: 0, HostID: os.Getgid(), Size: 1}},
		Pdeathsig:   syscall.SIGKILL,
	}
	if n.Cgroups {
		if parent, err := ownCgroup("/proc/self/cgroup", cgroupRoot); err == nil {
			if cg, err := newCgroup(parent, spec.Limits); err == nil {
				c.cg = cg
				cmd.SysProcAttr.UseCgroupFD, cmd.SysProcAttr.CgroupFD = true, cg.FD()
			}
		}
	}
	var closers fdSet
	if in != nil {
		cmd.Stdin, cmd.Stdout, cmd.Stderr = in.Stdin, in.Stdout, in.Stderr
		if spec.TTY != nil {
			cmd.SysProcAttr.Setsid, cmd.SysProcAttr.Setctty, cmd.SysProcAttr.Ctty = true, true, 0
		}
	} else {
		var err error
		if closers, err = c.wireStdio(cmd, spec); err != nil {
			c.cleanup()
			return nil, err
		}
	}
	cfgR, cfgW, err := os.Pipe()
	if err != nil {
		c.cleanup()
		closers.close()
		return nil, err
	}
	cmd.ExtraFiles = []*os.File{cfgR}
	if in != nil {
		cmd.ExtraFiles = append(cmd.ExtraFiles, in.Egress)
	}
	c.cmd = cmd

	started := make(chan error, 1)
	go func() {
		// Pdeathsig fires when the thread that forked the child exits, so that
		// thread must outlive the run.
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		err := cmd.Start()
		_ = cfgR.Close()
		closers.close()
		started <- err
		if err != nil {
			return
		}
		c.exit, c.err = exitStatus(cmd.Wait())
		c.cleanup()
		close(c.done)
	}()
	if err := <-started; err != nil {
		_ = cfgW.Close()
		c.cleanup()
		return nil, fmt.Errorf("contained: start the sandbox (%s): %w", hint(err), err)
	}
	go func() {
		_, _ = cfgW.Write(cfg)
		_ = cfgW.Close()
		clear(cfg)
	}()
	return c, nil
}

func hint(err error) string {
	if errors.Is(err, syscall.EPERM) || errors.Is(err, syscall.EACCES) || errors.Is(err, syscall.EINVAL) {
		return "unprivileged user namespaces may be disabled; run `keylatch doctor --sandbox`"
	}
	return "see `keylatch doctor --sandbox`"
}

// fdSet holds the child-side descriptors the parent closes after the start.
type fdSet []*os.File

func (s fdSet) close() {
	for _, f := range s {
		_ = f.Close()
	}
}

// streamSet is the three standard streams of a run: the sandbox's ends and the
// ends the daemon keeps.
type streamSet struct {
	childIn, childOut, childErr *os.File
	stdin                       io.WriteCloser
	stdout, stderr              io.Reader
	master                      *os.File
}

// openStreams makes the pipes of a run, or its pseudo-terminal.
func openStreams(tty *Winsize) (*streamSet, error) {
	if tty != nil {
		master, slave, err := openPTY(*tty)
		if err != nil {
			return nil, err
		}
		return &streamSet{childIn: slave, childOut: slave, childErr: slave, master: master, stdin: keepOpen{master}, stdout: ptyReader{master}}, nil
	}
	inR, inW, err := os.Pipe()
	if err != nil {
		return nil, err
	}
	outR, outW, err := os.Pipe()
	if err != nil {
		_ = inR.Close()
		_ = inW.Close()
		return nil, err
	}
	errR, errW, err := os.Pipe()
	if err != nil {
		for _, f := range []*os.File{inR, inW, outR, outW} {
			_ = f.Close()
		}
		return nil, err
	}
	return &streamSet{childIn: inR, childOut: outW, childErr: errW, stdin: inW, stdout: outR, stderr: errR}, nil
}

// childEnds are the descriptors the daemon closes once the sandbox holds them.
func (s *streamSet) childEnds() fdSet {
	if s.master != nil {
		return fdSet{s.childIn}
	}
	return fdSet{s.childIn, s.childOut, s.childErr}
}

// closeParent releases the daemon's ends of a run that did not start.
func (s *streamSet) closeParent() {
	for _, c := range []any{s.stdin, s.stdout, s.stderr, s.master} {
		if cl, ok := c.(io.Closer); ok {
			_ = cl.Close()
		}
	}
}

func (c *child) wireStdio(cmd *exec.Cmd, spec Spec) (fdSet, error) {
	ss, err := openStreams(spec.TTY)
	if err != nil {
		return nil, err
	}
	cmd.Stdin, cmd.Stdout, cmd.Stderr = ss.childIn, ss.childOut, ss.childErr
	if spec.TTY != nil {
		cmd.SysProcAttr.Setsid, cmd.SysProcAttr.Setctty, cmd.SysProcAttr.Ctty = true, true, 0
	}
	c.master, c.stdin, c.stdout, c.stderr = ss.master, ss.stdin, ss.stdout, ss.stderr
	return ss.childEnds(), nil
}

func exitStatus(err error) (int, error) {
	if err == nil {
		return 0, nil
	}
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		if code := ee.ExitCode(); code >= 0 {
			return code, nil
		}
		return 128 + int(syscall.SIGKILL), nil
	}
	return 0, err
}

func (c *child) cleanup() {
	c.once.Do(func() {
		if c.cg != nil {
			c.cg.Kill()
			c.cg.Remove()
		}
	})
}

func (c *child) Stdin() io.WriteCloser { return c.stdin }
func (c *child) Stdout() io.Reader     { return c.stdout }
func (c *child) Stderr() io.Reader     { return c.stderr }

func (c *child) Resize(rows, cols uint16) error {
	if c.master == nil {
		return errors.New("contained: the run has no terminal")
	}
	return setWinsize(c.master, Winsize{Rows: rows, Cols: cols})
}

func (c *child) Signal(sig int) error {
	if c.cmd.Process == nil {
		return errors.New("contained: not started")
	}
	return c.cmd.Process.Signal(syscall.Signal(sig))
}

func (c *child) Kill() {
	if c.cg != nil {
		c.cg.Kill()
	}
	if c.cmd != nil && c.cmd.Process != nil {
		_ = c.cmd.Process.Kill()
	}
}

func (c *child) Wait() (int, error) {
	<-c.done
	return c.exit, c.err
}
