//go:build keylatch_ci_upstream && !windows

package brokerd

import (
	"os"
	"syscall"
)

// onlyAdminWrites reports whether only root can have written the file.
func onlyAdminWrites(info os.FileInfo) bool {
	st, ok := info.Sys().(*syscall.Stat_t)
	return ok && st.Uid == 0 && info.Mode().Perm()&0o022 == 0
}
