package contained

import (
	"errors"
	"os"
)

// openPTY always fails: a contained run has no terminal on macOS.
func openPTY(Winsize) (master, slave *os.File, err error) {
	return nil, nil, errors.New("contained: terminal runs are not supported on macOS")
}
