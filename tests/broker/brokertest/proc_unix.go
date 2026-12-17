//go:build broker && !windows

package brokertest

import (
	"os"
	"os/exec"
	"syscall"
)

// ownGroup puts the command in its own process group and kills the group on
// timeout, so a stuck child does not outlive the test.
func ownGroup(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }
}

// canElevate reports whether passwordless sudo works.
func canElevate() bool {
	res, err := execCmd(os.Environ(), "", "sudo", "-n", "true")
	return err == nil && res.Code == 0
}

// withoutFilePrivileges has nothing to switch off: sudo gives no privilege that
// a shell could have left on.
func withoutFilePrivileges() (restore func()) { return func() {} }
