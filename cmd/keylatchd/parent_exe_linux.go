package main

import (
	"errors"
	"fmt"
	"os"
)

// parentExecutable returns the path of the process that started this one. It
// reads the link before and after confirming the parent did not change, so a
// parent that exits and leaves its pid to a stranger is not mistaken for it.
func parentExecutable() (string, error) {
	ppid := os.Getppid()
	if ppid <= 1 {
		return "", errors.New("keylatchd: no parent process")
	}
	exe, err := os.Readlink(fmt.Sprintf("/proc/%d/exe", ppid))
	if err != nil {
		return "", err
	}
	if os.Getppid() != ppid {
		return "", errors.New("keylatchd: parent process changed")
	}
	return exe, nil
}
