package contained

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
)

const sandboxExec = "/usr/bin/sandbox-exec"

// Probe reports whether Seatbelt is available.
func Probe() Report {
	_, err := os.Stat(sandboxExec)
	return seatbeltReport(err)
}

// Inherited are the descriptors of a run whose streams another process made, as
// the sandbox helper's launcher gets them. The caller keeps ownership.
type Inherited struct {
	Stdin, Stdout, Stderr *os.File
}

// Start launches spec under a Seatbelt profile. The child reaches the network
// only through a forwarder on loopback that the profile names, so a run holds
// the forwarder's port for its lifetime.
func (n *Native) Start(spec Spec) (Child, error) {
	if err := spec.Validate(); err != nil {
		return nil, err
	}
	return n.start(spec, nil)
}

// StartInherited launches spec under a Seatbelt profile with the streams the
// caller holds. The forwarder is the broker's, not this process's: the spec
// names its port and has no egress of its own.
func (n *Native) StartInherited(spec Spec, in Inherited) (Child, error) {
	if err := spec.validate(false); err != nil {
		return nil, err
	}
	return n.start(spec, &in)
}

func (n *Native) start(spec Spec, in *Inherited) (Child, error) {
	if spec.TTY != nil {
		return nil, errors.New("contained: terminal runs are not supported on macOS")
	}
	if dev, ino := FileIdentity(spec.Project); spec.ProjectIno != 0 && (dev != spec.ProjectDev || ino != spec.ProjectIno) {
		return nil, errors.New("contained: the project changed after it was checked")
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
	profile, err := SeatbeltProfileFor(spec)
	if err != nil {
		return nil, err
	}
	var nonce [8]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return nil, err
	}
	marker := hex.EncodeToString(nonce[:])
	env := append(hostEnv(spec), runMarkerEnv+"="+marker)
	target, err := lookPathIn(env, spec.Argv[0], nil)
	if err != nil {
		return nil, err
	}
	var l net.Listener
	if in == nil {
		if l, err = proxyListener(spec); err != nil {
			return nil, err
		}
		egress := filepath.Join(spec.EgressDir, EgressSocket)
		dial := func() (net.Conn, error) { return net.Dial("unix", egress) }
		if spec.ProxyToken != "" {
			go ForwardAuthenticated(l, dial, spec.ProxyToken)
		} else {
			go Forward(l, dial)
		}
	}

	cmd := exec.Command(sandboxExec, sandboxExecArgs(profile, target, spec.Argv)...) //nolint:gosec // G204: the sandbox binary is fixed, the target is the caller's command
	cmd.Env, cmd.Dir = env, spec.Dir
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	reaper := newRunReaper(marker)
	hooks := hostHooks{
		signal: func(p *os.Process, sig int) error { return syscall.Kill(-p.Pid, syscall.Signal(sig)) },
		kill: func(p *os.Process) {
			_ = syscall.Kill(-p.Pid, syscall.SIGKILL)
			reaper.killAll()
		},
		started: reaper.begin,
		cleanup: func() {
			reaper.close()
			if l != nil {
				_ = l.Close()
			}
			_ = os.RemoveAll(home)
			_ = os.RemoveAll(tmp)
		},
	}
	var child Child
	if in != nil {
		cmd.Stdin, cmd.Stdout, cmd.Stderr = in.Stdin, in.Stdout, in.Stderr
		child, err = (&hostChild{}).start(cmd, hooks, nil, nil)
	} else {
		child, err = startHostCmd(cmd, hooks)
	}
	if err != nil {
		reaper.close()
		if l != nil {
			_ = l.Close()
		}
		_ = os.RemoveAll(home)
		_ = os.RemoveAll(tmp)
		return nil, err
	}
	return child, nil
}

// SeatbeltProfileFor is the profile Start applies to spec; the project, home and temporary directories must exist.
func SeatbeltProfileFor(spec Spec) (string, error) {
	return SeatbeltProfile(seatbeltParams(spec, realDir))
}

func realDir(p string) string {
	r, err := filepath.EvalSymlinks(p)
	if err != nil {
		return ""
	}
	return r
}
