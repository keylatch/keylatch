package contained

import (
	"errors"
	"fmt"
	"os"
	"slices"
	"syscall"
)

// launchEgressFD is zero: the forwarder is in the broker, so the sandbox's
// egress is a loopback port and no descriptor.
const launchEgressFD = 0

// startInherited builds the sandbox with the streams the helper passed.
func startInherited(spec Spec) (Child, error) {
	return (&Native{}).StartInherited(spec, Inherited{Stdin: os.Stdin, Stdout: os.Stdout, Stderr: os.Stderr})
}

// verifyAccount fails unless this process is the account the helper started it
// as: its user and group ids, its groups, and no way back to root. macOS has no
// call that reads the saved ids, so they are tried instead: a process whose
// saved user id is root can become root, and one whose saved group id is root
// can become that group.
func verifyAccount(lr launchRequest) error {
	for _, id := range []int{os.Getuid(), os.Geteuid()} {
		if uint32(id) != lr.UID { //nolint:gosec // G115: ids fit
			return fmt.Errorf("the launcher runs as uid %d, not the %d it was started for", id, lr.UID)
		}
	}
	for _, id := range []int{os.Getgid(), os.Getegid()} {
		if uint32(id) != lr.GID { //nolint:gosec // G115: ids fit
			return fmt.Errorf("the launcher runs as gid %d, not the %d it was started for", id, lr.GID)
		}
	}
	if err := syscall.Setuid(0); err == nil {
		return errors.New("the launcher can become root: its saved user id is root's")
	}
	if lr.GID != 0 {
		if err := syscall.Setgid(0); err == nil {
			return errors.New("the launcher can become group 0: its saved group id is root's")
		}
	}
	groups, err := os.Getgroups()
	if err != nil {
		return err
	}
	// The effective group may or may not be in the list the system returns.
	have := withoutGroup(groups, lr.GID)
	want := withoutGroup(toInts(lr.Groups), lr.GID)
	if !slices.Equal(have, want) {
		return fmt.Errorf("the launcher's groups are %v, not the %v it was started with", have, want)
	}
	return nil
}

func toInts(ids []uint32) []int {
	out := make([]int, len(ids))
	for i, id := range ids {
		out[i] = int(id)
	}
	return out
}

// withoutGroup returns the sorted, distinct groups other than gid.
func withoutGroup(groups []int, gid uint32) []int {
	var out []int
	for _, g := range groups {
		if uint32(g) != gid && !slices.Contains(out, g) { //nolint:gosec // G115: ids fit
			out = append(out, g)
		}
	}
	slices.Sort(out)
	return out
}
