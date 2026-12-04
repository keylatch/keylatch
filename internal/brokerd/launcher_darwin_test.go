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

	launcher := containedLauncher()
	assert.Equal(t, &contained.Remote{Socket: SandboxSocket}, launcher)
	_, loopback := launcher.(contained.LoopbackLauncher)
	assert.True(t, loopback, "the forwarder's listener is on loopback, so each run needs a port of its own")
}

// The daemon takes the socket launchd made, and the clients, the helper and the
// property list name the same path.
func TestBrokerSocketIsTheOneLaunchdMakes(t *testing.T) {
	assert.Equal(t, macBrokerSocket, DefaultSocket)
	assert.Equal(t, macBrokerSocket, paths.BrokerSocket(func(string) string { return "" }))
	assert.Equal(t, macBrokerSocket, contained.BrokerSocket)
	plist, err := macospkg.Files.ReadFile(MacBrokerLabel + ".plist")
	require.NoError(t, err)
	assert.Contains(t, string(plist), "<string>"+macBrokerSocket+"</string>")
}

// Where launchd did not start the daemon there is no socket of its to take, and
// the daemon falls back to binding a path of its own.
func TestLaunchdListenerIsAbsentOutsideLaunchd(t *testing.T) {
	_, ok := launchdListener()
	assert.False(t, ok)
}
