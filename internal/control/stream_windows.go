//go:build windows

package control

import (
	"fmt"
	"os"
	"os/exec"
	"syscall"

	"github.com/keylatch/keylatch/internal/backend/childstore"
)

// storeEnvValue is what the child reads from childstore.EnvFD: the value of the
// store pipe's handle, which is the same in the child as in this process.
func storeEnvValue(child *os.File) string { return fmt.Sprint(child.Fd()) }

// startWithStore starts cmd with the store pipe as the one handle it inherits
// besides its standard streams. The handle is inheritable only while the child
// starts.
func startWithStore(cmd *exec.Cmd, child *os.File) error {
	restore, err := childstore.Inheritable(child)
	if err != nil {
		return err
	}
	defer restore()
	if cmd.SysProcAttr == nil {
		cmd.SysProcAttr = &syscall.SysProcAttr{}
	}
	cmd.SysProcAttr.AdditionalInheritedHandles = append(cmd.SysProcAttr.AdditionalInheritedHandles, syscall.Handle(child.Fd()))
	return cmd.Start()
}
