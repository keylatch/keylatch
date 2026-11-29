//go:build !linux && !windows && !darwin

package cli

import (
	"runtime"

	"github.com/spf13/cobra"

	"github.com/keylatch/keylatch/internal/llmcontext"
)

// launchThroughBroker refuses: this platform cannot start a harness that the
// system broker recognizes as an agent.
func launchThroughBroker(*cobra.Command, llmcontext.Lookup, []string) error {
	return NewUsageError("launch: not available on %s with the system broker installed, because the broker could not tell the harness from your own processes", runtime.GOOS)
}
