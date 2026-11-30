//go:build broker && windows

package brokertest

import (
	"os/exec"
	"strconv"
)

// ownGroup kills the whole process tree on timeout.
func ownGroup(cmd *exec.Cmd) {
	cmd.Cancel = func() error {
		return exec.Command("taskkill", "/T", "/F", "/PID", strconv.Itoa(cmd.Process.Pid)).Run()
	}
}
