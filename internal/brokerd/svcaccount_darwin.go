package brokerd

import (
	"context"
	"fmt"
	"os"
)

// hostMacInspector reads the accounts, LaunchDaemons and programs of this
// Mac. It is one value for the daemon, so the digests and code requirements it
// has read stay known between releases.
var hostMacInspector = &macInspector{Run: ExecRunner{}, Root: "/", Files: &hostFiles{}}

func newMacInspector() UnitInspector { return hostMacInspector }

// MacCheckProgram refuses, before anything is created, a program the broker
// would refuse to enroll: one that does not exist, or that a user other than
// root can replace or reach by a directory above it.
func MacCheckProgram(program []string) error {
	if err := checkMacProgramArgs(program); err != nil {
		return err
	}
	if len(program) == 0 {
		return fmt.Errorf("no program")
	}
	_, err := hostMacInspector.program(program)
	return err
}

// macServiceLockFile serialises the creation of service accounts. It belongs
// to root and is closed to every other account, so no user can hold the lock.
const macServiceLockFile = "/var/db/keylatch/service.lock"

// MacServiceLock takes an exclusive lock on macServiceLockFile as root and
// holds it until released. The file is created (through run, as root) with
// mode 0600, and the lock is taken by a root helper, lockf, that waits at most
// thirty seconds, so an enrollment is never stalled for longer and a user
// cannot stall one at all.
func MacServiceLock(run Runner) func(ctx context.Context) (func(), error) {
	return func(ctx context.Context) (func(), error) {
		if _, err := run.Run(ctx, nil, "/bin/sh", "-c", `umask 077 && touch "$1" && chmod 600 "$1"`, "sh", macServiceLockFile); err != nil {
			return nil, fmt.Errorf("create the service account lock: %w", err)
		}
		helper := []string{"/usr/bin/lockf", "-k", "-t", "30", macServiceLockFile, "/bin/sh", "-c", "echo " + lockedLine + "; cat >/dev/null"}
		if os.Geteuid() != 0 {
			helper = append([]string{"/usr/bin/sudo"}, helper...)
		}
		return startLockHelper(ctx, helper[0], helper[1:]...)
	}
}
