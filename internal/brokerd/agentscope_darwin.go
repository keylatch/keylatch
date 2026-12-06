//go:build darwin && cgo

package brokerd

/*
#include <errno.h>
#include <libproc.h>
#include <stddef.h>
#include <stdint.h>

// The PID version comes from the proc_pidinfo flavor 17, whose record the
// macOS SDK headers leave out. The kernel fills a 56-byte record with the PID
// version as the int32 at offset 32; a shorter reply is refused below. Unlike
// PROC_PIDTBSDINFO, the kernel serves this flavor for a process of another
// user, which the broker account always reads.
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

static int uniqueInfo(int pid, struct kl_uniqidentifierinfo *i) {
	errno = 0;
	int n = proc_pidinfo(pid, KL_PIDUNIQIDENTIFIERINFO, 0, i, (int)sizeof(*i));
	if (n == (int)sizeof(*i)) return 0;
	return errno ? errno : ESRCH;
}
*/
import "C"

import (
	"errors"
	"fmt"
	"io/fs"
	"syscall"

	"golang.org/x/sys/unix"
)

// libprocTable reads the process table the way any account may read another
// account's processes: the kern.proc.pid sysctl for the parent and start
// time, and libproc's unique identifier flavor for the PID version, the value
// an audit token carries. The PID version is read before and after the
// sysctl, so the two describe one process even if its pid is reused between
// the reads. Nothing here depends on code signing.
type libprocTable struct{}

func newProcTable() procTable { return libprocTable{} }

func (libprocTable) Info(pid int) (procInfo, error) {
	before, err := pidVersion(pid)
	if err != nil {
		return procInfo{}, err
	}
	kp, err := unix.SysctlKinfoProc("kern.proc.pid", pid)
	if errors.Is(err, syscall.EIO) {
		// The sysctl answers an empty record for a pid with no process,
		// which x/sys reports as EIO.
		return procInfo{}, fmt.Errorf("process %d is gone: %w", pid, fs.ErrNotExist)
	}
	if err != nil {
		var errno syscall.Errno
		if errors.As(err, &errno) {
			return procInfo{}, procError(pid, errno)
		}
		return procInfo{}, fmt.Errorf("read process %d: %w", pid, err)
	}
	if int(kp.Proc.P_pid) != pid {
		return procInfo{}, fmt.Errorf("process %d is gone: %w", pid, fs.ErrNotExist)
	}
	after, err := pidVersion(pid)
	if err != nil {
		return procInfo{}, err
	}
	if after != before {
		return procInfo{}, fmt.Errorf("process %d is gone: %w", pid, fs.ErrNotExist)
	}
	return procInfo{
		PPID:    int(kp.Eproc.Ppid),
		Start:   uint64(kp.Proc.P_starttime.Sec)*1_000_000 + uint64(kp.Proc.P_starttime.Usec),
		Version: before,
	}, nil
}

func pidVersion(pid int) (uint32, error) {
	var uniq C.struct_kl_uniqidentifierinfo
	if errno := C.uniqueInfo(C.int(pid), &uniq); errno != 0 {
		return 0, procError(pid, syscall.Errno(errno))
	}
	return uint32(uniq.p_idversion), nil
}

func procError(pid int, errno syscall.Errno) error {
	if errno == syscall.ESRCH {
		return fmt.Errorf("process %d is gone: %w", pid, fs.ErrNotExist)
	}
	return fmt.Errorf("read process %d: %w", pid, errno)
}
