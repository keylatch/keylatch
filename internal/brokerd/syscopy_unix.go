//go:build !windows

package brokerd

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
)

// deleteAtRestart is nil: a running program can be deleted here, so nothing is
// left for a restart.
var deleteAtRestart func(path string) error

// createProgramFile creates path, which must not exist, for writing a copy, and
// does not follow a link at its name.
func createProgramFile(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o600) //nolint:gosec // G304: a new name in the system directory
}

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

// openEntry opens path without following a link at its name and without waiting
// on a pipe, and checks what it opened through the descriptor: a directory when dir
// is set, otherwise a regular file with no other hard link, owned by who uidOK
// accepts. A link, a pipe, a device or a hard link to another name is refused.
func openEntry(path string, dir bool, uidOK func(uint32) bool) (*os.File, error) {
	flags := os.O_RDONLY | syscall.O_NOFOLLOW | syscall.O_NONBLOCK
	if dir {
		flags |= syscall.O_DIRECTORY
	}
	f, err := os.OpenFile(path, flags, 0) //nolint:gosec // G304: a path of the installer's own
	if err != nil {
		return nil, err
	}
	info, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	switch {
	case !ok:
		err = errors.New("no owner to check")
	case dir && !info.IsDir():
		err = errors.New("not a directory")
	case !dir && !info.Mode().IsRegular():
		err = errors.New("not a regular file")
	case !dir && uint64(st.Nlink) != 1:
		err = fmt.Errorf("it has %d names: a hard link to another file", st.Nlink)
	case uidOK != nil && !uidOK(st.Uid):
		err = fmt.Errorf("it belongs to user %d: %w", st.Uid, errForeignOwner)
	}
	if err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return f, nil
}

// checkEntry is openEntry for a caller that only wants the answer.
func checkEntry(path string, dir bool, uidOK func(uint32) bool) error {
	f, err := openEntry(path, dir, uidOK)
	if err != nil {
		return err
	}
	return f.Close()
}

// chmodChecked sets the mode of path through the descriptor openEntry checked.
func chmodChecked(path string, mode os.FileMode, dir bool, uidOK func(uint32) bool) error {
	f, err := openEntry(path, dir, uidOK)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	return f.Chmod(mode)
}

// errForeignOwner marks an entry that another account owns.
var errForeignOwner = errors.New("it is owned by an account the installer does not expect")

// ensureAccountLog makes the broker's log at path, or keeps the one that is there:
// a regular file with one name, owned by an account keep accepts. A file that
// another account owns is removed and made again (never taken over with chown:
// it is a name in root's directory that was not that account's to make). The file
// is set to mode 0600 and handed to the broker's account through its descriptor.
// It never follows a link and refuses whatever else the name holds.
func ensureAccountLog(path string, keep func(uint32) bool, own func(f *os.File) error) error {
	var f *os.File
	for attempt := 0; f == nil; attempt++ {
		var err error
		f, err = os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o600) //nolint:gosec // G304: a path of the installer's own
		switch {
		case err == nil:
		case errors.Is(err, os.ErrExist) && attempt == 0:
			f, err = openEntry(path, false, keep)
			if errors.Is(err, errForeignOwner) {
				if rerr := os.Remove(path); rerr != nil {
					return rerr
				}
				f = nil
			} else if err != nil {
				return err
			}
		default:
			return err
		}
	}
	defer func() { _ = f.Close() }()
	if err := f.Chmod(0o600); err != nil {
		return err
	}
	if own == nil {
		return nil
	}
	return own(f)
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
