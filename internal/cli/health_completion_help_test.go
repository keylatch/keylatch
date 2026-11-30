package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestHealthCmd_HealthyStates(t *testing.T) {
	cfgDir := cbIsolate(t)

	out, _, err := cbRun(t, "health")
	require.NoError(t, err)
	assert.Equal(t, "config: not present (not bootstrapped)\nkeyring: not present (not bootstrapped)\nhealthy\n", out)

	_, _, err = cbRun(t, "setup", "--headless", "--backend", "file")
	require.NoError(t, err)
	out, _, err = cbRun(t, "health", "--probe-server")
	require.NoError(t, err)
	assert.Contains(t, out, "config: ok\nkeyring: ok\n")
	assert.Contains(t, out, "server: ")
	assert.True(t, strings.HasSuffix(out, "healthy\n"))

	krBytes, err := os.ReadFile(filepath.Join(cfgDir, "keyring", "keyring.json"))
	require.NoError(t, err)
	assert.NotContains(t, out, string(krBytes))
}

func TestResolveOperatingModeForDoctor(t *testing.T) {
	cbIsolate(t)
	assert.Equal(t, "standard", resolveOperatingModeForDoctor())

	t.Setenv("KEYLATCH_MODE", "canary")
	assert.Equal(t, "canary", resolveOperatingModeForDoctor())

	t.Setenv("KEYLATCH_MODE", "bogus")
	assert.Equal(t, "unknown", resolveOperatingModeForDoctor())
}
