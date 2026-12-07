//go:build !windows

package session

import (
	"os"
	"syscall"
)

// ownedByUs reports whether the current user owns the file.
func ownedByUs(info os.FileInfo) bool {
	st, ok := info.Sys().(*syscall.Stat_t)
	return ok && int(st.Uid) == os.Geteuid()
}

// ownedByUsOrRoot also accepts root, who owns the directories a service manager prepares.
func ownedByUsOrRoot(info os.FileInfo) bool {
	st, ok := info.Sys().(*syscall.Stat_t)
	return ok && (int(st.Uid) == os.Geteuid() || st.Uid == 0)
}

// openNoFollow opens a file for reading and refuses a symbolic link in the last element.
func openNoFollow(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
}
