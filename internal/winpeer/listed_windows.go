//go:build windows

package winpeer

import (
	"errors"
	"fmt"
	"io/fs"
	"strconv"
	"unsafe"

	"golang.org/x/sys/windows"
)

// listedProc is what the system's process list says about one process. Any
// account may read the list, so it describes another account's process that
// this account may not open: its parent and its creation time, which together
// with the pid name that one process for as long as it lives.
type listedProc struct {
	ppid    int
	created uint64
}

// listProcess finds pid in the system's process list. It returns an error
// wrapping fs.ErrNotExist when no process has that pid.
func listProcess(pid uint32) (listedProc, error) {
	buf, err := systemInformation(windows.SystemProcessInformation)
	if err != nil {
		return listedProc{}, err
	}
	for off := 0; off < len(buf); {
		e := (*windows.SYSTEM_PROCESS_INFORMATION)(unsafe.Pointer(&buf[off]))
		if uint32(e.UniqueProcessID) == pid { //nolint:gosec // G115: a pid fits 32 bits
			return listedProc{
				ppid:    int(e.InheritedFromUniqueProcessID), //nolint:gosec // G115: see above
				created: uint64(e.CreateTime),                //nolint:gosec // G115: a FILETIME count is non-negative
			}, nil
		}
		if e.NextEntryOffset == 0 {
			break
		}
		off += int(e.NextEntryOffset)
	}
	return listedProc{}, fmt.Errorf("winpeer: process %d: %w", pid, fs.ErrNotExist)
}

// systemInformation reads one NtQuerySystemInformation class, growing the
// buffer until the list fits.
func systemInformation(class int32) ([]byte, error) {
	size := uint32(256 << 10)
	for range 8 {
		buf := make([]byte, size)
		var need uint32
		err := windows.NtQuerySystemInformation(class, unsafe.Pointer(&buf[0]), size, &need)
		if err == nil {
			return buf[:need], nil
		}
		if !errors.Is(err, windows.STATUS_INFO_LENGTH_MISMATCH) {
			return nil, err
		}
		size = max(need+64<<10, size*2)
	}
	return nil, errors.New("winpeer: the process list kept growing")
}

// openListed describes a process this account may not open from the process
// list: its pid, parent and creation time. It has no handle, so its token and
// image are unreadable here, and its liveness is that the list still names a
// process with that pid and creation time.
func openListed(pid int) (*Proc, error) {
	l, err := listProcess(uint32(pid)) //nolint:gosec // G115: a PID is non-negative
	if err != nil {
		return nil, err
	}
	return &Proc{
		pid:     uint32(pid), //nolint:gosec // G115: see above
		created: l.created,
		denied:  true,
		start:   strconv.FormatUint(l.created, 10),
		ppid:    l.ppid,
	}, nil
}
