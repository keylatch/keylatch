package brokerd

import "github.com/keylatch/keylatch/internal/contained"

// containedUnsupported is why a platform has no contained runtime under the
// broker; Windows has one.
const containedUnsupported = ""

// containedLauncher is how the broker starts a contained run on this platform:
// through the sandbox helper, the on-demand system service that starts the
// AppContainer as the user the run is for. The broker's own account is not the
// user's and may not start a process with the user's token.
func containedLauncher(string) (launcher contained.Launcher, report func() contained.Report, supported bool) {
	return newSandboxLauncher(), nil, true
}

// runLimitsUnavailable is true where the helper cannot apply per-run limits.
const runLimitsUnavailable = false
