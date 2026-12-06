//go:build unix

package cli

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
)

// trustedKeylatchd returns the keylatchd to start for the keylatch at self. It
// is the file named keylatchd in the same directory once both are resolved
// through any links, and the file and its directory belong to this user or to
// root and cannot be written by their group or by others: a program anything
// else could replace is not started on a person's behalf.
func trustedKeylatchd(self string) (string, error) { return trustedKeylatchdFor(self, os.Getuid()) }

func trustedKeylatchdFor(self string, uid int) (string, error) {
	selfReal, err := filepath.EvalSymlinks(self)
	if err != nil {
		return "", err
	}
	dir := filepath.Dir(selfReal)
	binary, err := filepath.EvalSymlinks(filepath.Join(dir, "keylatchd"))
	if err != nil {
		return "", err
	}
	if filepath.Dir(binary) != dir {
		return "", errors.New("keylatchd resolves outside the directory of keylatch")
	}
	for _, p := range []string{binary, dir} {
		info, err := os.Stat(p)
		if err != nil {
			return "", err
		}
		if p == binary && !info.Mode().IsRegular() {
			return "", fmt.Errorf("%s is not a regular file", p)
		}
		st, ok := info.Sys().(*syscall.Stat_t)
		if !ok || (int(st.Uid) != uid && st.Uid != 0) {
			return "", fmt.Errorf("%s belongs to another user", p)
		}
		if info.Mode().Perm()&0o022 != 0 {
			return "", fmt.Errorf("%s can be written by its group or by others", p)
		}
	}
	return binary, nil
}
