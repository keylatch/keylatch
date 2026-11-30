package cli

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/keylatch/keylatch/internal/backend"
	"github.com/keylatch/keylatch/internal/config"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestConfigCmd_SetGetListPersist(t *testing.T) {
	cfgDir := cbIsolate(t)
	require.NoError(t, os.MkdirAll(cfgDir, 0o700))
	t.Setenv(backend.AllowUnsupportedEnv, "aws-sm")

	out, _, err := cbRun(t, "config", "get", "backend")
	require.NoError(t, err)
	assert.Equal(t, config.Default().Backend+"\n", out, "missing config falls back to defaults")

	out, _, err = cbRun(t, "config", "set", "backend", "awssm")
	require.NoError(t, err)
	assert.Equal(t, "set backend=aws-sm\n", out, "aliases are persisted canonically")

	out, _, err = cbRun(t, "config", "set", "MODE", "canary")
	require.NoError(t, err)
	assert.Equal(t, "set MODE=canary\n", out)

	out, _, err = cbRun(t, "config", "set", "default_namespace", "team-a")
	require.NoError(t, err)
	assert.Contains(t, out, "set default_namespace=team-a")

	cfg := cbLoadConfig(t, cfgDir)
	assert.Equal(t, "aws-sm", cfg.Backend)
	assert.Equal(t, "canary", cfg.Mode)
	assert.Equal(t, "team-a", cfg.DefaultNamespace)
	cbAssertMode(t, filepath.Join(cfgDir, "config.json"), 0o600)

	out, _, err = cbRun(t, "config", "get", "mode")
	require.NoError(t, err)
	assert.Equal(t, "canary\n", out)

	out, _, err = cbRun(t, "config", "get")
	require.NoError(t, err)
	assert.Contains(t, out, "backend = aws-sm\n")
	assert.Contains(t, out, "mode = canary\n")
	assert.Contains(t, out, "default_namespace = team-a\n")

	out, _, err = cbRun(t, "config", "get", "--json")
	require.NoError(t, err)
	var decoded map[string]any
	require.NoError(t, json.Unmarshal([]byte(out), &decoded))
	assert.Equal(t, "aws-sm", decoded["backend"])
}

func TestConfigCmd_CorruptConfigFallsBackToDefaults(t *testing.T) {
	cfgDir := cbIsolate(t)
	require.NoError(t, os.MkdirAll(cfgDir, 0o700))
	require.NoError(t, os.WriteFile(filepath.Join(cfgDir, "config.json"), []byte("{broken"), 0o600))

	out, _, err := cbRun(t, "config", "get")
	require.NoError(t, err)
	assert.Contains(t, out, "backend = "+config.Default().Backend)
}

func TestSetField_RejectsUnsupportedKinds(t *testing.T) {
	cfg := config.Default()
	err := setField(&cfg, "version", "2")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "cannot be set via config set")

	err = setField(&cfg, "telemetry", "on")
	require.Error(t, err)
	assert.Contains(t, err.Error(), `unknown config key "telemetry"`)

	err = setField(&cfg, "nope", "x")
	require.Error(t, err)
	assert.Contains(t, err.Error(), `unknown config key "nope"`)
}

func TestWriteIntegrationFiles_MkdirFailures(t *testing.T) {
	c, _, _ := cbBareCmd()
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, ".keylatch"), nil, 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "scripts"), nil, 0o600))

	err := writeIntegrationConfig(c, dir, "generic", langShell)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "mkdir")

	err = writeIntegrationScript(c, dir, "generic", langShell)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "mkdir")
}
