package sandbox_test

import (
	"runtime"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keylatch/keylatch/internal/harness/sandbox"
)

func TestRecordedSocketsAreTheOnlyOnesRemoved(t *testing.T) {
	m := parse(t, `{"sandbox":{"network":{"allowAllUnixSockets":true,"allowUnixSockets":["/run/mine.sock"]}}}`)
	added, changed, err := sandbox.HardenClaudeSettingsRecorded(m, []string{"/run/mine.sock", "/run/keylatch/broker.sock"}, false)
	require.NoError(t, err)
	assert.True(t, changed)
	assert.Equal(t, []string{"/run/keylatch/broker.sock"}, added.Sockets, "a socket already allowed is the user's")
	assert.False(t, added.AllUnixSockets, "a switch already on is the user's")
	assert.True(t, added.LocalBinding)

	_, err = sandbox.RemoveStateDenies(m, added)
	require.NoError(t, err)
	network := m["sandbox"].(map[string]any)["network"].(map[string]any)
	assert.Equal(t, []any{"/run/mine.sock"}, network["allowUnixSockets"])
	assert.Equal(t, true, network["allowAllUnixSockets"])
	assert.NotContains(t, network, "allowLocalBinding")
}

func TestRecordedSwitchesAreRestoredAndEmptyObjectsDropped(t *testing.T) {
	m := parse(t, `{}`)
	added, _, err := sandbox.HardenClaudeSettingsRecorded(m, []string{"/run/keylatch/broker.sock"}, false)
	require.NoError(t, err)
	assert.Equal(t, runtime.GOOS == "linux", added.AllUnixSockets)
	_, err = sandbox.RemoveStateDenies(m, added)
	require.NoError(t, err)
	assert.NotContains(t, m["sandbox"], "network")
}

func TestAnUpgradeClaimsSocketsAnOlderInstallWrote(t *testing.T) {
	m := parse(t, `{"sandbox":{"enabled":true,"network":{"allowUnixSockets":["/run/keylatch/broker.sock"]}}}`)
	added, _, err := sandbox.HardenClaudeSettingsRecorded(m, []string{"/run/keylatch/broker.sock"}, true)
	require.NoError(t, err)
	assert.Equal(t, []string{"/run/keylatch/broker.sock"}, added.Sockets)
	none, _, err := sandbox.HardenClaudeSettingsRecorded(parse(t, `{"sandbox":{"enabled":true,"network":{"allowUnixSockets":["/run/keylatch/broker.sock"]}}}`), []string{"/run/keylatch/broker.sock"}, false)
	require.NoError(t, err)
	assert.Empty(t, none.Sockets)
}
