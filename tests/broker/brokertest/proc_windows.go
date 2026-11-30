//go:build broker && windows

package brokertest

import (
	"os/exec"
	"strconv"

	"golang.org/x/sys/windows"
)

// ownGroup kills the whole process tree on timeout.
func ownGroup(cmd *exec.Cmd) {
	cmd.Cancel = func() error {
		return exec.Command("taskkill", "/T", "/F", "/PID", strconv.Itoa(cmd.Process.Pid)).Run()
	}
}

// canElevate reports whether this process token is elevated. It asks the
// token itself: a PATH lookup of whoami can land on the MSYS whoami that Git
// Bash puts first, which has no /groups.
func canElevate() bool {
	return windows.GetCurrentProcessToken().IsElevated()
}
