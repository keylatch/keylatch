package contained

import (
	"fmt"

	"golang.org/x/sys/unix"
)

// prctl is the system call, which a test replaces.
var prctl = unix.Prctl

// denyDebugging makes the process undumpable: a process of the same user can
// then neither attach to it nor read its memory without the capability to
// override that, whatever the system's ptrace setting. It is done once the
// sandbox is built, which the system refuses to an undumpable process (it
// writes the new namespace's maps through files that process then does not own).
func denyDebugging() error {
	if err := prctl(unix.PR_SET_DUMPABLE, 0, 0, 0, 0); err != nil {
		return fmt.Errorf("make the launcher undumpable: %w", err)
	}
	return nil
}
