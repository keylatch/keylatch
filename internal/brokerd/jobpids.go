package brokerd

import "encoding/binary"

// jobListHeader is the size of the two ULONG counts that start a
// JOBOBJECT_BASIC_PROCESS_ID_LIST, before its ULONG_PTR pids.
const jobListHeader = 8

// parseJobProcessIDs reads a JOBOBJECT_BASIC_PROCESS_ID_LIST whose pids are
// ptr bytes wide. complete is false when the buffer held fewer pids than the
// job has (assigned), so the caller asks again with room for assigned.
func parseJobProcessIDs(buf []byte, ptr int) (ids []uint32, assigned uint32, complete bool) {
	if len(buf) < jobListHeader || (ptr != 4 && ptr != 8) {
		return nil, 0, false
	}
	assigned = binary.LittleEndian.Uint32(buf[0:4])
	listed := binary.LittleEndian.Uint32(buf[4:8])
	if listed < assigned || jobListHeader+int(listed)*ptr > len(buf) {
		return nil, assigned, false
	}
	ids = make([]uint32, 0, listed)
	for i := range int(listed) {
		off := jobListHeader + i*ptr
		var pid uint64
		if ptr == 8 {
			pid = binary.LittleEndian.Uint64(buf[off:])
		} else {
			pid = uint64(binary.LittleEndian.Uint32(buf[off:]))
		}
		ids = append(ids, uint32(pid)) //nolint:gosec // G115: a pid fits 32 bits
	}
	return ids, assigned, true
}
