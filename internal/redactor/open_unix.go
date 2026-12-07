//go:build !windows

package redactor

import (
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"
)

// openRegular opens path, which lies below root, for reading without following
// a link at any component, or waiting on a device or a pipe, and returns nil when
// what it opened is not a regular file. The daemon scans a project it does not
// own after a command that could run in it has ended: a file or a directory
// swapped for a link in the meantime must not send the scan elsewhere, and a
// pipe must not stall it. Each component is opened relative to the directory
// before it with O_NOFOLLOW, so there is no window between a check and the open.
func openRegular(root, path string) (*os.File, error) {
	rel, err := filepath.Rel(root, path)
	if err != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, "../") {
		return nil, unix.EINVAL
	}
	dir, err := unix.Open(root, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	parts := strings.Split(rel, string(filepath.Separator))
	for _, part := range parts[:len(parts)-1] {
		next, err := unix.Openat(dir, part, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		_ = unix.Close(dir)
		if err != nil {
			return nil, err
		}
		dir = next
	}
	fd, err := unix.Openat(dir, parts[len(parts)-1], unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	_ = unix.Close(dir)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), path) //nolint:gosec // G115: a descriptor fits
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		_ = f.Close()
		return nil, err
	}
	return f, nil
}
