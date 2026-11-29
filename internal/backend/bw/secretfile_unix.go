//go:build !windows

package bw

import (
	"errors"
	"fmt"
	"os"
	"syscall"
)

// checkSecretFile accepts a regular file (a symlink is followed, as Docker and
// Kubernetes mount secrets) that is owned by this user or root and that no
// group or other user can write. Docker secrets are usually mode 0400 or 0444.
//
// Errors never carry the path: callers name the variable that set it, so a
// logged error cannot be mistaken for, or turned into, a leak.
func checkSecretFile(path string) error {
	info, err := os.Stat(path)
	if errors.Is(err, os.ErrNotExist) {
		return errors.New("the file does not exist")
	}
	if err != nil {
		return errors.New("the file cannot be read")
	}
	if !info.Mode().IsRegular() {
		return errors.New("not a regular file")
	}
	if info.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("mode %04o lets a group or other user write it (use 0400 or 0600)", info.Mode().Perm())
	}
	if st, ok := info.Sys().(*syscall.Stat_t); ok {
		if uid := uint32(os.Geteuid()); st.Uid != uid && st.Uid != 0 { //nolint:gosec // G115: euid is never negative on unix
			return fmt.Errorf("owned by uid %d, not by this user (%d) or root", st.Uid, uid)
		}
	}
	return nil
}
