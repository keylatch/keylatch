//go:build containment && darwin

package containment

// The contained runtime on macOS: any process of the same user can read another process's exec-time environment, so the child holds only a placeholder.

import (
	"testing"

	"golang.org/x/sys/unix"

	"github.com/keylatch/keylatch/tests/containment/testdata/hosttest"
)

func TestContainedChildHoldsOnlyAPlaceholderToAProcargsReader(t *testing.T) {
	requireSeatbelt(t)
	hosttest.PlaceholderOnlyRun(t, func(pid int) ([]byte, error) {
		return unix.SysctlRaw("kern.procargs2", pid)
	})
}
