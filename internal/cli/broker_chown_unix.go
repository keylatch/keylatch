//go:build !windows

package cli

import (
	"fmt"
	"os"
	"syscall"
)

// chownNoFollow gives path to uid and gid through a descriptor opened without
// following a link at its name or waiting on a pipe. What it opened must be a
// directory, or a regular file with no other hard link, and must belong to root or
// to uid already (a second name for a file of root's would hand that file over).
// The account the path belongs to could swap a link in; nothing here follows one.
func chownNoFollow(path string, uid, gid int) error {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0) //nolint:gosec // G304: a path of the installer's own
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	if err != nil {
		return err
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	switch {
	case !ok:
		return fmt.Errorf("%s: no owner to check", path)
	case !info.IsDir() && !info.Mode().IsRegular():
		return fmt.Errorf("%s is not a regular file or a directory", path)
	case info.Mode().IsRegular() && uint64(st.Nlink) != 1:
		return fmt.Errorf("%s has %d names: it is a hard link to another file", path, st.Nlink)
	case st.Uid != 0 && int(st.Uid) != uid:
		return fmt.Errorf("%s belongs to user %d, which is neither root nor the account it is given to", path, st.Uid)
	}
	return f.Chown(uid, gid)
}
