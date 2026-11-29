//go:build windows

package gatewayctl

import (
	"os/exec"
	"syscall"
)

// detach starts the child in a new process group without a console so closing
// the UI does not stop it (CREATE_NEW_PROCESS_GROUP | DETACHED_PROCESS).
func detach(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{CreationFlags: 0x00000200 | 0x00000008, HideWindow: true}
}
