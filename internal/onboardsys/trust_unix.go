//go:build !windows

package onboardsys

import (
	"os"
	"path/filepath"
	"runtime"
	"syscall"
)

// macAdminGroup is the group of administrator accounts, which owns the
// application directories a signed app is installed into.
const macAdminGroup = 80

// trustedExecutable resolves exe and reports whether only the administrator can
// change it: the file and every directory above it belong to root and cannot be
// written by anyone else.
func trustedExecutable(exe string) (string, bool) {
	path, err := resolveExecutable(exe)
	if err != nil {
		return "", false
	}
	info, err := os.Stat(path)
	if err != nil || !info.Mode().IsRegular() {
		return "", false
	}
	for p := path; ; p = filepath.Dir(p) {
		fi, err := os.Stat(p)
		if err != nil {
			return "", false
		}
		st, ok := fi.Sys().(*syscall.Stat_t)
		if !ok || st.Uid != 0 || !onlyAdminWrites(fi.Mode(), st.Gid) {
			return "", false
		}
		if p == filepath.Dir(p) {
			return path, true
		}
	}
}

func onlyAdminWrites(mode os.FileMode, gid uint32) bool {
	if mode&0o002 != 0 {
		return false
	}
	if mode&0o020 == 0 {
		return true
	}
	return runtime.GOOS == "darwin" && gid == macAdminGroup
}
