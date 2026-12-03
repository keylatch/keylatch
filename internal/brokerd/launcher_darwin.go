package brokerd

import "github.com/keylatch/keylatch/internal/contained"

// SandboxSocket is the socket of the sandbox helper, which starts each contained
// run as the user it is for: the broker's own account is not the user's. Only
// the broker's group can connect to it.
const SandboxSocket = "/var/run/dev.keylatch.sandbox.sock"

// containedUnsupported is why a platform has no contained runtime under the
// broker; macOS has one.
const containedUnsupported = ""

// containedLauncher is how the broker starts a contained run on this platform.
func containedLauncher(string) (launcher contained.Launcher, report func() contained.Report, supported bool) {
	return &contained.Remote{Socket: SandboxSocket}, nil, true
}

// runLimitsUnavailable is true where the helper cannot apply per-run limits.
const runLimitsUnavailable = true
