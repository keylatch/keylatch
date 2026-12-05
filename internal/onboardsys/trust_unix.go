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

// TrustedExecutable resolves exe and reports whether only the administrator can
// change it: the file and every directory above it belong to root and cannot be
// written by anyone else. The resolved path is returned, so the caller runs the
// file that was checked and not a link someone can retarget.
func TrustedExecutable(exe string) (string, bool) {
	path, err := resolveExecutable(exe)
	if err != nil {
		return "", false
	}
	info, err := os.Stat(path)
	if err != nil || !info.Mode().IsRegular() {
		return "", false
	}
	return TrustedChain(path, func(uid uint32) bool { return uid == 0 }, "/")
}

// TrustedChain is TrustedExecutable with the owners that count as the
// administrator decided by admin, and the walk up ending at stop (the root of
// the file system for the real check).
func TrustedChain(path string, admin func(uid uint32) bool, stop string) (string, bool) {
	resolved, err := filepath.EvalSymlinks(path)
	if err != nil {
		return "", false
	}
	for p := resolved; ; p = filepath.Dir(p) {
		fi, err := os.Stat(p)
		if err != nil {
			return "", false
		}
		st, ok := fi.Sys().(*syscall.Stat_t)
		if !ok || !admin(st.Uid) || !onlyAdminWrites(fi.Mode(), st.Gid) {
			return "", false
		}
		if p == stop || p == filepath.Dir(p) {
			return resolved, true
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

// SystemSudo is the sudo of the system, found at its fixed locations and never
// through PATH: the program that gains administrator rights must not be one a
// user directory can shadow.
func SystemSudo() string { return fixedProgram("/usr/bin/sudo", "/bin/sudo") }

// SystemPowerShell has no meaning outside Windows.
func SystemPowerShell() string { return "" }

// SystemDirectory is the Windows system directory; no program runs from it here.
func SystemDirectory() string { return `C:\Windows\System32` }

// ElevatedEnv is everything the privileged install inherits: a fixed PATH and
// nothing from the account that asked for it.
func ElevatedEnv(string) []string {
	return []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin"}
}

func fixedProgram(candidates ...string) string {
	for _, p := range candidates {
		if info, err := os.Stat(p); err == nil && info.Mode().IsRegular() {
			return p
		}
	}
	return ""
}
