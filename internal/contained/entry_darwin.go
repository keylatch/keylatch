package contained

import (
	"os"
	"path/filepath"
)

// runAsHelper runs the sandbox helper, or the launcher it starts as the user a
// run is for, when the binary was started under that name.
func runAsHelper() bool {
	switch filepath.Base(os.Args[0]) {
	case HelperArg0:
		os.Exit(RunHelper(os.Stderr))
	case LaunchArg0:
		os.Exit(runLauncher(os.Stderr))
	}
	return false
}
