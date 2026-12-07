//go:build darwin && cgo

package main

/*
#include <libproc.h>
#include <stdint.h>
*/
import "C"

import (
	"errors"
	"os"
	"unsafe"
)

// parentExecutable returns the path of the file the parent process runs, from
// proc_pidpath (the text vnode), not from an argument the parent chose. The
// parent is checked again afterwards so a reused pid is not mistaken for it.
func parentExecutable() (string, error) {
	ppid := os.Getppid()
	if ppid <= 1 {
		return "", errors.New("keylatchd: no parent process")
	}
	buf := make([]byte, C.PROC_PIDPATHINFO_MAXSIZE)
	n := C.proc_pidpath(C.int(ppid), unsafe.Pointer(&buf[0]), C.uint32_t(len(buf)))
	if n <= 0 {
		return "", errors.New("keylatchd: parent executable path unavailable")
	}
	if os.Getppid() != ppid {
		return "", errors.New("keylatchd: parent process changed")
	}
	return string(buf[:n]), nil
}
