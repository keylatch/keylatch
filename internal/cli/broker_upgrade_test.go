//go:build !windows

package cli

import (
	"runtime"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestBrokerUpgradeWithoutRootInstallsNothingAndRestartsNothing(t *testing.T) {
	prev := brokerEuid
	brokerEuid = func() int { return 1000 }
	t.Cleanup(func() { brokerEuid = prev })
	setElevated(t, false)

	out, _, err := caRun(t, nil, "broker", "upgrade")
	require.Error(t, err)
	if runtime.GOOS == "linux" || runtime.GOOS == "darwin" {
		assert.Contains(t, err.Error(), "sudo keylatch setup broker")
	}
	assert.NotContains(t, out, "+ ", "the restart is not attempted when the files could not be rewritten")
}
