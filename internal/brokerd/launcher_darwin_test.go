package brokerd

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keylatch/keylatch/internal/contained"
	"github.com/keylatch/keylatch/internal/paths"
	macospkg "github.com/keylatch/keylatch/packaging/macos"
)

// The broker dials the socket the sandbox helper's job owns, and the helper
// takes requests from the account the broker runs under.
func TestSandboxHelperIsWhereTheBrokerDials(t *testing.T) {
	plist, err := macospkg.Files.ReadFile(MacSandboxLabel + ".plist")
	require.NoError(t, err)
	assert.Contains(t, string(plist), "<string>"+SandboxSocket+"</string>")
	assert.Equal(t, MacAccount, paths.BrokerUser)

	launcher, _, supported := containedLauncher("")
	require.True(t, supported)
	assert.Equal(t, &contained.Remote{Socket: SandboxSocket}, launcher)
	_, loopback := launcher.(contained.LoopbackLauncher)
	assert.True(t, loopback, "the forwarder's listener is on loopback, so each run needs a port of its own")
}
