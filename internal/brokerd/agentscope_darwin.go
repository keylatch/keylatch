//go:build darwin && cgo

package brokerd

/*
#include <errno.h>
#include <libproc.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/proc_info.h>

// The PID version comes from the proc_pidinfo flavor 17, whose record the
// macOS SDK headers leave out. The kernel fills a 56-byte record with the PID
// version as the int32 at offset 32; a shorter reply is refused below.
#define KL_PIDUNIQIDENTIFIERINFO 17

struct kl_uniqidentifierinfo {
	uint8_t  p_uuid[16];
	uint64_t p_uniqueid;
	uint64_t p_puniqueid;
	int32_t  p_idversion;
	int32_t  p_reserve1;
	uint64_t p_reserve2;
	uint64_t p_reserve3;
};

_Static_assert(sizeof(struct kl_uniqidentifierinfo) == 56, "proc_uniqidentifierinfo is 56 bytes");
_Static_assert(offsetof(struct kl_uniqidentifierinfo, p_idversion) == 32, "p_idversion is at offset 32");

static int bsdInfo(int pid, struct proc_bsdinfo *i) {
	errno = 0;
	int n = proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, i, (int)sizeof(*i));
	if (n == (int)sizeof(*i)) return 0;
	return errno ? errno : ESRCH;
}

static int uniqueInfo(int pid, struct kl_uniqidentifierinfo *i) {
	errno = 0;
	int n = proc_pidinfo(pid, KL_PIDUNIQIDENTIFIERINFO, 0, i, (int)sizeof(*i));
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
// call: PROC_PIDTBSDINFO for the parent and start time, and the unique
// identifier flavor for the PID version, the value an audit token carries.
// Nothing here depends on code signing.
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
	var uniq C.struct_kl_uniqidentifierinfo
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
