//go:build containment && windows

package containment

// The contained runtime on Windows: any process of the same user can read another process's environment from its PEB, so the child holds only a placeholder.

import (
	"testing"

	"github.com/keylatch/keylatch/tests/containment/testdata/hosttest"
)

func TestContainedChildHoldsOnlyAPlaceholderToAPEBReader(t *testing.T) {
	requireAppContainer(t)
	hosttest.PlaceholderOnlyRun(t, processEnvironment)
}
