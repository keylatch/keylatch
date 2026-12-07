package contained

import (
	"fmt"
	"syscall"
)

// ptDenyAttach is PT_DENY_ATTACH.
const ptDenyAttach = 31

// denyDebugging has the system refuse a debugger's attach to the process, which
// is how a process of the same user would read its memory.
func denyDebugging() error {
	if _, _, errno := syscall.Syscall6(syscall.SYS_PTRACE, ptDenyAttach, 0, 0, 0, 0, 0); errno != 0 {
		return fmt.Errorf("refuse debuggers: %w", errno)
	}
	return nil
}
