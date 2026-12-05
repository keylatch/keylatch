//go:build !windows

package onboardsys

import (
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"syscall"
)

// macAdminGroup is the group of administrator accounts, which owns the
// application directories a signed app is installed into.
const macAdminGroup = 80

// TrustedExecutable resolves exe and reports whether only the administrator can
// change it: the file and every directory above it belong to root and no group
// or other account can write to them. The resolved path is returned, so the
// caller runs the file that was checked and not a link someone can retarget.
// Nothing pins the content, so a program run by path (through sudo, say) must
// pass this check and not the looser one of TrustedProgram.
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

// TrustedSystemTool is TrustedExecutable for the tools that ask for
// administrator rights (pkexec, osascript).
func TrustedSystemTool(path string) (string, bool) { return TrustedExecutable(path) }

// TrustedProgram checks the program an administrator-rights install will run
// and returns the SHA-256 of exactly the file it checked. The file is opened
// once; that open file must belong to root and not be writable by a group or
// anyone else, every directory above it must belong to root and be writable by
// no one else except, on macOS, the admin group that owns the application
// folders, and the path must still name the open file afterwards. An account
// that can only author its own files cannot make a file that passes, so the
// digest pins content root installed even where a directory above is writable
// by the admin group. The digest is what makes that allowance safe: a caller
// must run only a copy that matches it.
func TrustedProgram(exe string) (resolved, digest string, ok bool) {
	return trustedProgram(exe, func(uid uint32) bool { return uid == 0 }, "/")
}

func trustedProgram(exe string, admin func(uid uint32) bool, stop string) (string, string, bool) {
	path, err := resolveExecutable(exe)
	if err != nil {
		return "", "", false
	}
	f, err := os.Open(path) //nolint:gosec // the program being checked
	if err != nil {
		return "", "", false
	}
	defer func() { _ = f.Close() }()
	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() {
		return "", "", false
	}
	st, isStat := fi.Sys().(*syscall.Stat_t)
	if !isStat || !admin(st.Uid) || fi.Mode()&0o022 != 0 {
		return "", "", false
	}
	if _, ok := trustedChain(path, admin, stop, adminGroupMayWrite); !ok {
		return "", "", false
	}
	if now, err := os.Lstat(path); err != nil || !os.SameFile(fi, now) {
		return "", "", false
	}
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", "", false
	}
	return path, hex.EncodeToString(h.Sum(nil)), true
}

// TrustedChain is TrustedExecutable with the owners that count as the
// administrator decided by admin, and the walk up ending at stop (the root of
// the file system for the real check).
func TrustedChain(path string, admin func(uid uint32) bool, stop string) (string, bool) {
	return trustedChain(path, admin, stop, onlyOwnerWrites)
}

// trustedChain resolves path and walks from it up to stop, requiring each entry
// to belong to an administrator and to pass writable.
func trustedChain(path string, admin func(uid uint32) bool, stop string, writable func(os.FileMode, uint32) bool) (string, bool) {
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
		if !ok || !admin(st.Uid) || !writable(fi.Mode(), st.Gid) {
			return "", false
		}
		if p == stop || p == filepath.Dir(p) {
			return resolved, true
		}
	}
}

// onlyOwnerWrites reports that neither a group nor other accounts can write.
func onlyOwnerWrites(mode os.FileMode, _ uint32) bool { return mode&0o022 == 0 }

// adminGroupMayWrite is onlyOwnerWrites that also lets the macOS admin group
// write, for the directories of a program whose content is pinned by digest.
func adminGroupMayWrite(mode os.FileMode, gid uint32) bool {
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
