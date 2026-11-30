//go:build linux

package cli

import (
	"encoding/binary"
	"errors"
	"os"
	"os/signal"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

func init() {
	becomeSubreaper = func() { _ = unix.Prctl(unix.PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0) }
	reapOrphans = startReaper
}

// startReaper reaps the orphans the launcher adopted as subreaper, on every
// SIGCHLD and once a second as a backstop for a signal that coalesced. main is
// the harness's own process: exec.Cmd.Wait collects it. The returned function
// stops the reaper.
func startReaper(main int) func() {
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGCHLD)
	done := make(chan struct{})
	finished := make(chan struct{})
	go func() {
		defer close(finished)
		tick := time.NewTicker(time.Second)
		defer tick.Stop()
		for {
			select {
			case <-sig:
			case <-tick.C:
			case <-done:
				return
			}
			reapZombies(main)
		}
	}()
	return func() {
		signal.Stop(sig)
		close(done)
		<-finished
	}
}

// reapZombies collects every exited child except main and returns how many it
// reaped. waitid with WNOWAIT only looks, so main is never taken from
// exec.Cmd.Wait; when main is the next zombie it stops, and the next tick
// continues once Wait has collected it.
func reapZombies(main int) int {
	n := 0
	for {
		var info unix.Siginfo
		err := unix.Waitid(unix.P_ALL, 0, &info, unix.WEXITED|unix.WNOWAIT|unix.WNOHANG, nil)
		if errors.Is(err, syscall.EINTR) {
			continue
		}
		if err != nil {
			return n
		}
		pid := siginfoPID(&info)
		if pid <= 0 || pid == main {
			return n
		}
		var ws syscall.WaitStatus
		if _, err := syscall.Wait4(pid, &ws, syscall.WNOHANG, nil); err != nil && !errors.Is(err, syscall.EINTR) {
			return n
		}
		n++
	}
}

// siginfoPID reads si_pid of a siginfo_t: after three ints, aligned to the
// pointer-sized union that holds it.
func siginfoPID(info *unix.Siginfo) int {
	off := (3*4 + int(unsafe.Sizeof(uintptr(0))) - 1) &^ (int(unsafe.Sizeof(uintptr(0))) - 1)
	raw := unsafe.Slice((*byte)(unsafe.Pointer(info)), unsafe.Sizeof(*info)) //nolint:gosec // G103: x/sys/unix has no accessor for si_pid; the slice covers exactly the struct
	return int(int32(binary.NativeEndian.Uint32(raw[off:])))                 //nolint:gosec // G115: si_pid is a pid_t (int32); this reads its bits
}
