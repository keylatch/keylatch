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

// adminOnlyWritable reports that the file behind path and its directory belong
// to root and that no one else can write to either.
func adminOnlyWritable(path string) bool {
	resolved, err := filepath.EvalSymlinks(path)
	if err != nil {
		return false
	}
	for _, p := range []string{resolved, filepath.Dir(resolved)} {
		info, err := os.Stat(p)
		if err != nil {
			return false
		}
		st, ok := info.Sys().(*syscall.Stat_t)
		if !ok || st.Uid != 0 || info.Mode().Perm()&0o022 != 0 {
			return false
		}
	}
	return true
}
