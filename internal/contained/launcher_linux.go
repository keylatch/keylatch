package contained

import (
	"fmt"
	"os"
	"slices"

	"golang.org/x/sys/unix"
)

// launchEgressFD is where the connection factory the helper passes appears in
// the launcher and in the sandbox.
const launchEgressFD = inheritedEgressFD

// startInherited builds the sandbox with the streams the helper passed and the
// connection factory as descriptor 4.
func startInherited(spec Spec) (Child, error) {
	self, err := os.Executable()
	if err != nil {
		return nil, err
	}
	native := &Native{Binary: self}
	return native.StartInherited(spec, Inherited{Stdin: os.Stdin, Stdout: os.Stdout, Stderr: os.Stderr, Egress: os.NewFile(inheritedEgressFD, "egress")})
}

// verifyAccount fails unless this process is the account the helper started it
// as: all three of its user ids, all three of its group ids and its groups.
func verifyAccount(lr launchRequest) error {
	ru, eu, su := unix.Getresuid()
	rg, eg, sg := unix.Getresgid()
	for _, id := range []int{ru, eu, su} {
		if uint32(id) != lr.UID { //nolint:gosec // G115: ids fit
			return fmt.Errorf("the launcher runs as uid %d, not the %d it was started for", id, lr.UID)
		}
	}
	for _, id := range []int{rg, eg, sg} {
		if uint32(id) != lr.GID { //nolint:gosec // G115: ids fit
			return fmt.Errorf("the launcher runs as gid %d, not the %d it was started for", id, lr.GID)
		}
	}
	groups, err := os.Getgroups()
	if err != nil {
		return err
	}
	have := make([]uint32, len(groups))
	for i, g := range groups {
		have[i] = uint32(g) //nolint:gosec // G115: ids fit
	}
	want := slices.Clone(lr.Groups)
	slices.Sort(have)
	slices.Sort(want)
	if !slices.Equal(have, want) {
		return fmt.Errorf("the launcher's groups are %v, not the %v it was started with", have, want)
	}
	return nil
}
