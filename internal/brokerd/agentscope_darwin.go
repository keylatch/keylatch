//go:build darwin && cgo

package brokerd

/*
#include <errno.h>
#include <libproc.h>
#include <sys/proc_info.h>

static int bsdInfo(int pid, struct proc_bsdinfo *i) {
	errno = 0;
	int n = proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, i, (int)sizeof(*i));
	if (n == (int)sizeof(*i)) return 0;
	return errno ? errno : ESRCH;
}

static int uniqueInfo(int pid, struct proc_uniqidentifierinfo *i) {
	errno = 0;
	int n = proc_pidinfo(pid, PROC_PIDUNIQIDENTIFIERINFO, 0, i, (int)sizeof(*i));
	if (n == (int)sizeof(*i)) return 0;
	return errno ? errno : ESRCH;
}
*/
import "C"

import (
	"fmt"
	"io/fs"
	"syscall"
)

// libprocTable reads the process table with proc_pidinfo, a public libproc
// call: PROC_PIDTBSDINFO for the parent and start time, and
// PROC_PIDUNIQIDENTIFIERINFO for the PID version, the value an audit token
// carries. Nothing here depends on code signing.
type libprocTable struct{}

func newProcTable() procTable { return libprocTable{} }

func (libprocTable) Info(pid int) (procInfo, error) {
	var bsd C.struct_proc_bsdinfo
	if errno := C.bsdInfo(C.int(pid), &bsd); errno != 0 {
		return procInfo{}, procError(pid, syscall.Errno(errno))
	}
	if int(bsd.pbi_pid) != pid {
		return procInfo{}, fmt.Errorf("process %d is gone: %w", pid, fs.ErrNotExist)
	}
	var uniq C.struct_proc_uniqidentifierinfo
	if errno := C.uniqueInfo(C.int(pid), &uniq); errno != 0 {
		return procInfo{}, procError(pid, syscall.Errno(errno))
	}
	return procInfo{
		PPID:    int(bsd.pbi_ppid),
		Start:   uint64(bsd.pbi_start_tvsec)*1_000_000 + uint64(bsd.pbi_start_tvusec),
		Version: uint32(uniq.p_idversion),
	}, nil
}

func procError(pid int, errno syscall.Errno) error {
	if errno == syscall.ESRCH {
		return fmt.Errorf("process %d is gone: %w", pid, fs.ErrNotExist)
	}
	return fmt.Errorf("read process %d: %w", pid, errno)
}
