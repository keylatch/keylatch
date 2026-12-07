//go:build containment && windows

package containment

// Escape cases for the placeholder runtime on Windows: the child holds placeholders that become real only toward bound hosts.

import (
	"testing"

	"github.com/keylatch/keylatch/tests/containment/testdata/hosttest"
)

func TestPlaceholderEnvironmentHoldsOnlyPlaceholders(t *testing.T) {
	hosttest.PlaceholderEnvironment(t)
}

func TestPlaceholderDirectEgressCarriesNoCredential(t *testing.T) {
	hosttest.PlaceholderDirectEgressCarriesNoCredential(t)
}

func TestPlaceholderSlotAndHostRules(t *testing.T) {
	hosttest.PlaceholderSlotAndHostRules(t)
}

func TestPlaceholderCasesLinuxRunsInsideBubblewrap(t *testing.T) {
	t.Run("exfiltration routes are closed", func(t *testing.T) {
		t.Skip("the placeholder runtime does not sandbox the child on Windows; the Linux case proves bubblewrap's network namespace, not the runtime. The direct egress case above proves what it owes: nothing the child sends carries the credential")
	})
	t.Run("tools work unmodified", func(t *testing.T) {
		t.Skip("needs gh, vercel, node and python on the runner; the substitution rules are the same on every operating system and the Linux suite runs the tools")
	})
}
