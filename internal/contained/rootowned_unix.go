//go:build !windows

package contained

import (
	"fmt"
	"os"
	"path/filepath"
	"syscall"
)

// VerifyRootOwned fails unless path is a regular file and it, and every
// directory above it up to and including stop, belongs to uid and is not
// writable by its group or by others, with links resolved. The root sandbox
// helper runs this program as root and as the user a run is for: anyone who
// could replace it, or a directory on the way to it, would be handed both.
func VerifyRootOwned(path, stop string, uid uint32) error {
	real, err := filepath.EvalSymlinks(path)
	if err != nil {
		return fmt.Errorf("%s is not there: install the Keylatch package first: %w", path, err)
	}
	info, err := os.Stat(real)
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("%s is not a regular file", real)
	}
	stop, err = filepath.EvalSymlinks(stop)
	if err != nil {
		return err
	}
	for p := real; ; p = filepath.Dir(p) {
		fi, err := os.Stat(p)
		if err != nil {
			return err
		}
		st, ok := fi.Sys().(*syscall.Stat_t)
		if !ok || st.Uid != uid {
			return fmt.Errorf("%s is not owned by root: install the program with sudo into a directory root owns", p)
		}
		if fi.Mode().Perm()&0o022 != 0 {
			return fmt.Errorf("%s can be written by its group or by others, so the program it holds could be replaced", p)
		}
		if p == stop || p == filepath.Dir(p) {
			return nil
		}
	}
}
