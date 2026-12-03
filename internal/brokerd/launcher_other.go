//go:build !linux && !windows

package brokerd

import "github.com/keylatch/keylatch/internal/contained"

// containedUnsupported is why the broker serves no contained runtime here: a
// sandbox that ran as the broker's account would hold more than its user does,
// and starting one as the user needs a helper this platform does not have yet.
const containedUnsupported = "the system broker does not serve the contained runtime on this platform; use the in-user daemon (keylatchd serve)"

func containedLauncher(string) (launcher contained.Launcher, report func() contained.Report, supported bool) {
	return nil, nil, false
}
