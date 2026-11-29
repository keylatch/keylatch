//go:build !windows

package bw

import (
	"fmt"
	"os"
	"syscall"
)

// checkSecretFile accepts a regular file (a symlink is followed, as Docker and
// Kubernetes mount secrets) that is owned by this user or root and that no
// group or other user can write. Docker secrets are usually mode 0400 or 0444.
func checkSecretFile(path string) error {
	info, err := os.Stat(path)
	if err != nil {
		return fmt.Errorf("stat %s: %w", path, err)
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("%s is not a regular file", path)
	}
	if info.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("%s has mode %04o: a group or other user can write it (use 0400 or 0600)", path, info.Mode().Perm())
	}
	if st, ok := info.Sys().(*syscall.Stat_t); ok {
		if uid := uint32(os.Geteuid()); st.Uid != uid && st.Uid != 0 { //nolint:gosec // G115: euid is never negative on unix
			return fmt.Errorf("%s is owned by uid %d, not by this user (%d) or root", path, st.Uid, uid)
		}
	}
	return nil
}
