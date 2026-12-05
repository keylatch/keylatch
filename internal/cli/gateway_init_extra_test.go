package cli

import (
	"crypto/rand"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keylatch/keylatch/internal/paths"
)

func TestGatewayInit_MigratesARawSigningKeyUnderTheKEK(t *testing.T) {
	cbIsolate(t)
	_, _, err := cbRun(t, "setup", "--headless", "--backend", "file")
	require.NoError(t, err)

	raw := make([]byte, 32)
	_, err = rand.Read(raw)
	require.NoError(t, err)
	legacy := paths.GatewaySigningKey(os.Getenv)
	require.NoError(t, os.MkdirAll(filepath.Dir(legacy), 0o700))
	require.NoError(t, os.WriteFile(legacy, raw, 0o600))

	out, _, err := cbRun(t, "gateway", "init")
	require.NoError(t, err)
	assert.Contains(t, out, "gateway: signing key migrated under the KEK")
	_, err = os.Stat(paths.GatewaySigningKeyWrapped(os.Getenv))
	assert.NoError(t, err, "the wrapped key exists")
	_, err = os.Stat(legacy)
	assert.True(t, os.IsNotExist(err), "the raw key file is gone")
	got, err := LoadGatewaySigningKey(os.Getenv, false)
	require.NoError(t, err)
	assert.Equal(t, raw, got, "the same key, now wrapped")
}

func TestGatewayInit_KeepsCustomisedSettingsAndFillsTheRest(t *testing.T) {
	cbIsolate(t)
	_, _, err := cbRun(t, "setup", "--headless", "--backend", "file")
	require.NoError(t, err)
	cfgPath := paths.GatewayConfig(os.Getenv)
	require.NoError(t, os.MkdirAll(filepath.Dir(cfgPath), 0o700))
	require.NoError(t, os.WriteFile(cfgPath, []byte(`{"bind":"127.0.0.1:9999"}`), 0o600))

	out, _, err := cbRun(t, "gateway", "init")
	require.NoError(t, err)
	assert.Contains(t, out, "gateway: kept existing values: bind")
	assert.Contains(t, out, "gateway: filled missing fields with defaults: mode")
	var cfg map[string]any
	data, err := os.ReadFile(cfgPath)
	require.NoError(t, err)
	require.NoError(t, json.Unmarshal(data, &cfg))
	assert.Equal(t, "127.0.0.1:9999", cfg["bind"])
	assert.Equal(t, "local_process", cfg["mode"])
}

func TestGatewayInit_ReplacesAConfigThatIsNotJSON(t *testing.T) {
	cbIsolate(t)
	_, _, err := cbRun(t, "setup", "--headless", "--backend", "file")
	require.NoError(t, err)
	cfgPath := paths.GatewayConfig(os.Getenv)
	require.NoError(t, os.MkdirAll(filepath.Dir(cfgPath), 0o700))
	require.NoError(t, os.WriteFile(cfgPath, []byte("{broken"), 0o600))

	out, errOut, err := cbRun(t, "gateway", "init")
	require.NoError(t, err)
	assert.Contains(t, errOut, "is not valid JSON")
	assert.Contains(t, errOut, "rewriting with defaults")
	assert.NotContains(t, out, "kept existing values")
	var cfg map[string]any
	data, err := os.ReadFile(cfgPath)
	require.NoError(t, err)
	require.NoError(t, json.Unmarshal(data, &cfg), "the file is valid JSON again")
	assert.Equal(t, "127.0.0.1:7878", cfg["bind"])
}

func TestGatewayInit_ComposeAndKeyFailures(t *testing.T) {
	cbIsolate(t)
	_, _, err := cbRun(t, "setup", "--headless", "--backend", "file")
	require.NoError(t, err)
	_, _, err = cbRun(t, "gateway", "init")
	require.NoError(t, err)

	compose := filepath.Join(paths.GatewayDir(os.Getenv), "docker-compose.yml")
	require.NoError(t, os.MkdirAll(compose, 0o700), "a directory where the file belongs")
	_, _, err = cbRun(t, "gateway", "init", "--docker")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "gateway init: write compose")

	require.NoError(t, os.WriteFile(paths.GatewaySigningKeyWrapped(os.Getenv), []byte("garbage"), 0o600))
	_, _, err = cbRun(t, "gateway", "init")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "gateway init: signing key")
}

func TestGatewayUp_StopsWhenItsInitStepFails(t *testing.T) {
	cbIsolate(t)
	blocker := filepath.Join(t.TempDir(), "blocker")
	require.NoError(t, os.WriteFile(blocker, nil, 0o600))
	t.Setenv("KEYLATCH_GATEWAY_DIR", filepath.Join(blocker, "gw"))
	_, _, err := cbRun(t, "gateway", "up", "--port", "0")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "gateway init: mkdir")
}
