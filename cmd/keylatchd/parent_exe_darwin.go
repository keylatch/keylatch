package main

import (
	"bytes"
	"errors"
	"os"

	"golang.org/x/sys/unix"
)

// parentExecutable returns the path of the process that started this one,
// from its kern.procargs2 dump (a 4-byte argc, then the executable path). The
// parent is checked again afterwards so a reused pid is not mistaken for it.
func parentExecutable() (string, error) {
	ppid := os.Getppid()
	if ppid <= 1 {
		return "", errors.New("keylatchd: no parent process")
	}
	raw, err := unix.SysctlRaw("kern.procargs2", ppid)
	if err != nil {
		return "", err
	}
	if len(raw) < 5 {
		return "", errors.New("keylatchd: short kern.procargs2")
	}
	end := bytes.IndexByte(raw[4:], 0)
	if end <= 0 {
		return "", errors.New("keylatchd: kern.procargs2 has no executable path")
	}
	if os.Getppid() != ppid {
		return "", errors.New("keylatchd: parent process changed")
	}
	return string(raw[4 : 4+end]), nil
}
