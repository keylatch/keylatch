//go:build windows

package budget

import (
	"os"

	"golang.org/x/sys/windows"
)

// lockExclusive takes a non-blocking exclusive lock on f. held is false when
// another holder has it.
func lockExclusive(f *os.File) (held bool, err error) {
	err = windows.LockFileEx(windows.Handle(f.Fd()), windows.LOCKFILE_EXCLUSIVE_LOCK|windows.LOCKFILE_FAIL_IMMEDIATELY, 0, 1, 0, new(windows.Overlapped))
	if err == nil {
		return true, nil
	}
	if err == windows.ERROR_LOCK_VIOLATION {
		return false, nil
	}
	return false, err
}
