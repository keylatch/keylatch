package liveproven

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The embedded list must be the release-checks file byte for byte.
func TestEmbeddedMatchesReleaseChecks(t *testing.T) {
	want, err := os.ReadFile(filepath.Join("..", "..", "..", "release-checks", "live-proven.json"))
	require.NoError(t, err)
	assert.Equal(t, string(want), string(data), "copy release-checks/live-proven.json to internal/registry/liveproven/")
}

func TestStatus(t *testing.T) {
	assert.Equal(t, StatusLiveProven, Status("openai"))
	assert.Equal(t, StatusCommunity, Status("sendgrid"))
	assert.Equal(t, []string{"placeholder"}, Modes("github-app"))
	assert.Nil(t, Modes("sendgrid"))
}

func TestModesAreRuntimeModes(t *testing.T) {
	valid := map[string]bool{"gateway": true, "placeholder": true, "adapter": true, "minted": true, "contained": true}
	for _, id := range IDs() {
		require.NotEmptyf(t, Modes(id), "%s lists no mode", id)
		for _, m := range Modes(id) {
			assert.Truef(t, valid[m], "%s: %q is not a runtime mode", id, m)
		}
	}
}
