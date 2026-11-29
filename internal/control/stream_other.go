//go:build !windows

package control

import (
	"fmt"
	"os"
	"os/exec"

	"github.com/keylatch/keylatch/internal/backend/childstore"
)

// storeEnvValue is what the child reads from childstore.EnvFD: the descriptor
// number it inherits as its first extra file.
func storeEnvValue(*os.File) string { return fmt.Sprint(childstore.ChildFD) }

// startWithStore starts cmd with the store socket as its first extra file.
func startWithStore(cmd *exec.Cmd, child *os.File) error {
	cmd.ExtraFiles = []*os.File{child}
	return cmd.Start()
}
