//go:build !linux && !darwin && !windows

package brokerd

import "github.com/keylatch/keylatch/internal/contained"

// containedUnsupported is why the broker serves no contained runtime on a
// platform without a sandbox helper: a sandbox that ran as the broker's account
// would hold more than its user does.
const containedUnsupported = "the system broker does not serve the contained runtime on this platform; use the in-user daemon (keylatchd serve)"

func containedLauncher(string) (launcher contained.Launcher, report func() contained.Report, supported bool) {
	return nil, nil, false
}

// runLimitsUnavailable is true where the helper cannot apply per-run limits.
const runLimitsUnavailable = true
