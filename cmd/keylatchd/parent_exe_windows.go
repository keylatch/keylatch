package main

import (
	"errors"
	"os"

	"golang.org/x/sys/windows"
)

// parentExecutable returns the full image path of the process that started
// this one. Windows keeps a dead parent's pid in the child, so the parent is
// accepted only if it was created before this process.
func parentExecutable() (string, error) {
	ppid := uint32(os.Getppid()) //nolint:gosec // Windows PIDs are 32-bit
	if ppid == 0 {
		return "", errors.New("keylatchd: no parent process")
	}
	parent, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, ppid)
	if err != nil {
		return "", err
	}
	defer windows.CloseHandle(parent) //nolint:errcheck // query-only handle
	created := func(h windows.Handle) (uint64, error) {
		var c, e, k, u windows.Filetime
		if err := windows.GetProcessTimes(h, &c, &e, &k, &u); err != nil {
			return 0, err
		}
		return uint64(c.HighDateTime)<<32 | uint64(c.LowDateTime), nil
	}
	parentStart, err := created(parent)
	if err != nil {
		return "", err
	}
	selfStart, err := created(windows.CurrentProcess())
	if err != nil {
		return "", err
	}
	if parentStart > selfStart {
		return "", errors.New("keylatchd: parent pid was reused")
	}
	buf := make([]uint16, windows.MAX_LONG_PATH)
	n := uint32(len(buf))
	if err := windows.QueryFullProcessImageName(parent, 0, &buf[0], &n); err != nil {
		return "", err
	}
	return windows.UTF16ToString(buf[:n]), nil
}
