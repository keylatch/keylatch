//go:build !windows

package brokerd

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
)

// ownSystemFile gives the open file to root and the group with id 0 (wheel on
// macOS) and sets its mode, on the descriptor and not on a path a user could swap.
func ownSystemFile(f *os.File, mode os.FileMode) error {
	if err := f.Chown(0, 0); err != nil {
		return err
	}
	return f.Chmod(mode)
}

// ownSystemDir gives a directory to root and its group 0 at mode 0755, through a
// descriptor opened without following a link.
func ownSystemDir(path string) error {
	d, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_DIRECTORY, 0) //nolint:gosec // G304: the installer's own directory
	if err != nil {
		return err
	}
	defer func() { _ = d.Close() }()
	if err := d.Chown(0, 0); err != nil {
		return err
	}
	return d.Chmod(0o755) //nolint:gosec // G302: a directory needs its execute bit to be entered; only root writes it
}

// openProgram opens the resolved path for reading and refuses a link at its name.
func openProgram(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0) //nolint:gosec // G304: the program being copied
}

// replaceProgram renames tmp over dest, which replaces a program that is running.
func replaceProgram(tmp, dest string) error { return os.Rename(tmp, dest) }

// verifyRootClosed fails unless path, or the nearest directory above it that exists
// when path is yet to be made, and every directory up to stop belong to root and
// are closed to a group and to others.
func verifyRootClosed(path, stop string) error {
	p := path
	for {
		if _, err := os.Lstat(p); err == nil {
			break
		}
		parent := filepath.Dir(p)
		if parent == p {
			return fmt.Errorf("%s is not there", path)
		}
		p = parent
	}
	real, err := filepath.EvalSymlinks(p)
	if err != nil {
		return err
	}
	stop, err = filepath.EvalSymlinks(stop)
	if err != nil {
		return err
	}
	for q := real; ; q = filepath.Dir(q) {
		fi, err := os.Stat(q)
		if err != nil {
			return err
		}
		st, ok := fi.Sys().(*syscall.Stat_t)
		if !ok || st.Uid != 0 {
			return fmt.Errorf("%s is not owned by root", q)
		}
		if fi.Mode().Perm()&0o022 != 0 {
			return fmt.Errorf("%s can be written by its group or by others", q)
		}
		if q == stop || q == filepath.Dir(q) {
			return nil
		}
	}
}

// chmodNoFollow sets the mode of the file or directory at path through a
// descriptor opened without following a link at its name.
func chmodNoFollow(path string, mode os.FileMode) error {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0) //nolint:gosec // G304: a path of the installer's own
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	return f.Chmod(mode)
}

// createNoFollow creates path, which must not exist (nor be a link, dangling or
// not), and writes data to it.
func createNoFollow(path string, data []byte, mode os.FileMode) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, mode) //nolint:gosec // G304: a path of the installer's own
	if err != nil {
		return err
	}
	_, werr := f.Write(data)
	if err := errors.Join(werr, f.Close()); err != nil {
		_ = os.Remove(path)
		return err
	}
	return nil
}
