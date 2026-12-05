//go:build !windows

package cli

import (
	"os"
	"path/filepath"
	"syscall"
)

// systemSudo is the sudo of the system, found at its fixed locations.
func systemSudo() string {
	for _, p := range []string{"/usr/bin/sudo", "/bin/sudo"} {
		if info, err := os.Stat(p); err == nil && info.Mode().IsRegular() {
			return p
		}
	}
	return ""
}

// systemPowerShell has no meaning outside Windows.
func systemPowerShell() string { return "" }

// elevatedEnv is everything the privileged install inherits: a fixed PATH and
// nothing from the account that asked for it.
func elevatedEnv(string) []string {
	return []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin"}
}

// trustedExecutable resolves path and reports that root owns the file and
// every directory above it and that no one else can write to any of them.
func trustedExecutable(path string) (string, bool) {
	return trustedChain(path, func(uid uint32) bool { return uid == 0 }, "/")
}

// trustedChain is trustedExecutable with the owners that count as the
// administrator decided by admin, and the walk up ending at stop (the root of
// the file system for the real check). The resolved path is returned, so the caller
// runs the file that was checked and not a link someone can retarget.
func trustedChain(path string, admin func(uid uint32) bool, stop string) (string, bool) {
	resolved, err := filepath.EvalSymlinks(path)
	if err != nil {
		return "", false
	}
	for p := resolved; ; p = filepath.Dir(p) {
		info, err := os.Stat(p)
		if err != nil {
			return "", false
		}
		st, ok := info.Sys().(*syscall.Stat_t)
		if !ok || !admin(st.Uid) || info.Mode().Perm()&0o022 != 0 {
			return "", false
		}
		if p == stop || p == filepath.Dir(p) {
			return resolved, true
		}
	}
}

// systemDirectory is the Windows system directory; no program runs from it here.
func systemDirectory() string { return `C:\Windows\System32` }
