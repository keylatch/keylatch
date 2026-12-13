//go:build !windows

package dockersetup

import (
	"errors"
	"os"
	"syscall"
)

// fileOwner is the user id that owns path.
func fileOwner(path string) (int, error) {
	fi, err := os.Stat(path)
	if err != nil {
		return 0, err
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, errors.New("no owner")
	}
	return int(st.Uid), nil
}
