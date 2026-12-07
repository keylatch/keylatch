package brokerd

import (
	"encoding/binary"
	"slices"
	"testing"
)

func jobList(ptr int, assigned uint32, pids ...uint64) []byte {
	buf := make([]byte, jobListHeader+len(pids)*ptr)
	binary.LittleEndian.PutUint32(buf[0:], assigned)
	binary.LittleEndian.PutUint32(buf[4:], uint32(len(pids))) //nolint:gosec // G115: a handful of pids
	for i, p := range pids {
		if ptr == 8 {
			binary.LittleEndian.PutUint64(buf[jobListHeader+i*8:], p)
		} else {
			binary.LittleEndian.PutUint32(buf[jobListHeader+i*4:], uint32(p)) //nolint:gosec // G115: test pids are small
		}
	}
	return buf
}

func TestParseJobProcessIDs(t *testing.T) {
	for _, ptr := range []int{8, 4} {
		ids, assigned, complete := parseJobProcessIDs(jobList(ptr, 3, 4242, 7, 1001), ptr)
		if !complete || assigned != 3 || !slices.Equal(ids, []uint32{4242, 7, 1001}) {
			t.Fatalf("ptr %d: %v %d %v", ptr, ids, assigned, complete)
		}
		// More processes than the buffer held: ask again with room for them.
		if _, assigned, complete := parseJobProcessIDs(jobList(ptr, 5, 1, 2), ptr); complete || assigned != 5 {
			t.Fatalf("ptr %d: a short list was complete (assigned %d)", ptr, assigned)
		}
		// A count the buffer cannot hold is not read past the buffer.
		short := jobList(ptr, 2, 1, 2)
		if _, _, complete := parseJobProcessIDs(short[:len(short)-1], ptr); complete {
			t.Fatalf("ptr %d: a truncated list was complete", ptr)
		}
	}
	if _, _, complete := parseJobProcessIDs([]byte{1, 2, 3}, 8); complete {
		t.Fatal("a buffer without a header was complete")
	}
}
