//go:build darwin || linux

package brokerd

import "github.com/keylatch/keylatch/internal/contained"

// containedUnsupported is why a platform has no contained runtime under the
// broker; here there is one.
const containedUnsupported = ""

// containedLauncher is how the broker starts a contained run on this platform:
// through the sandbox helper on its socket.
func containedLauncher() contained.Launcher { return &contained.Remote{Socket: SandboxSocket} }

// runLimitsUnavailable is true where the helper cannot apply per-run limits.
const runLimitsUnavailable = true
