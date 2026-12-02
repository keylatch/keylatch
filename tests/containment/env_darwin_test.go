//go:build containment && darwin

package containment

// The contained runtime on macOS: any process of the same user can read another process's exec-time environment (kern.procargs2), so the child
// holds only a placeholder.

import (
	"testing"

	"golang.org/x/sys/unix"

	"github.com/keylatch/keylatch/tests/containment/testdata/hosttest"
)

func TestContainedEnvironmentHoldsOnlyAPlaceholder(t *testing.T) {
	requireSeatbelt(t)
	hosttest.EnvironmentHoldsOnlyAPlaceholder(t)
}

func TestContainedEnvironmentIsPrivate(t *testing.T) {
	requireSeatbelt(t)
	hosttest.EnvironmentIsPrivate(t, func(pid int) ([]byte, error) {
		return unix.SysctlRaw("kern.procargs2", pid)
	}, nil)
}
