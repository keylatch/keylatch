//go:build !windows

package contained

import (
	"os"
	"syscall"
)

// FileIdentity returns the device and inode of path, or zeros when it has none.
func FileIdentity(path string) (dev, ino uint64) {
	info, err := os.Stat(path)
	if err != nil {
		return 0, 0
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, 0
	}
	return uint64(st.Dev), uint64(st.Ino) //nolint:gosec // G115: a device and an inode number, widened or kept
}
