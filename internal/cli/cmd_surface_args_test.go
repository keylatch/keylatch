package cli

import (
	"runtime"
	"testing"

	"github.com/keylatch/keylatch/internal/crypto/envelope"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSetupRejectsAnUnknownWord(t *testing.T) {
	caNewVault(t, envelope.XChaCha20Poly1305)
	_, _, err := caRun(t, nil, "setup", "bogus")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "unknown command")
	_, _, err = caRun(t, nil, "setup", "--install-guard")
	require.Error(t, err, "setup has no --install-guard; setup agent installs the guard")
}

func TestPolicyAllowMaxRequestsRefusesWhatAGrantCannotHold(t *testing.T) {
	caNewVault(t, envelope.XChaCha20Poly1305)
	for _, flag := range [][]string{{"--note", "x"}, {"--approval"}, {"--runtime", "gateway"}} {
		args := append([]string{"policy", "allow", "ci-bot", "openai", "--max-requests", "3"}, flag...)
		_, _, err := caRun(t, nil, args...)
		require.Error(t, err, "%v", flag)
		assert.Contains(t, err.Error(), flag[0])
	}
}

func TestConnectionAddExpiresAtNeedsAKnownConnection(t *testing.T) {
	caNewVault(t, envelope.XChaCha20Poly1305)
	_, _, err := caRun(t, nil, "connection", "add", "--expires-at", "2030-01-01T00:00:00Z")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "needs the connection name")

	_, _, err = caRun(t, nil, "connection", "add", "no-such-provider-xyz", "--expires-at", "2030-01-01T00:00:00Z")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "unknown connection")
}

func TestSetupCIExchangeNeedsAProvider(t *testing.T) {
	caNewVault(t, envelope.XChaCha20Poly1305)
	_, _, err := caRun(t, nil, "setup", "ci", "--audience", "keylatch")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "--provider")
}

func TestSetupVaultMigrationNeedsAMap(t *testing.T) {
	caNewVault(t, envelope.XChaCha20Poly1305)
	_, _, err := caRun(t, nil, "setup", "vault", "--to", "broker", "--plan", "plan.json")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "--map")
}

func TestBrokerUninstallUnprivilegedPrintsTheRootSteps(t *testing.T) {
	prev := processElevated
	processElevated = func() bool { return false }
	t.Cleanup(func() { processElevated = prev })
	out, _, err := caRun(t, nil, "broker", "uninstall")
	require.Error(t, err)
	if runtime.GOOS == "windows" {
		assert.Contains(t, out, "this needs an administrator")
		assert.Contains(t, err.Error(), "not running as an administrator")
	} else {
		assert.Contains(t, out, "as root")
		assert.Contains(t, err.Error(), "not running as root")
	}
	assert.NotContains(t, out, "+ ")
}
