package cli

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/keylatch/keylatch/internal/paths"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestGatewayUpFailsOnAConfigThatCannotBeDecoded(t *testing.T) {
	caNewEnv(t)
	home := t.TempDir()
	prevHome := operatorHome
	operatorHome = func() (string, error) { return home, nil }
	t.Cleanup(func() { operatorHome = prevHome })
	cfgPath := paths.DefaultConfig(home)
	require.NoError(t, os.MkdirAll(filepath.Dir(cfgPath), 0o700))
	require.NoError(t, os.WriteFile(cfgPath, []byte(`{"gateway": {"service": {"listen": `), 0o600))

	up := newGatewayUpCmd()
	up.SetOut(io.Discard)
	up.SetErr(io.Discard)
	up.SetArgs(nil)
	err := up.ExecuteContext(context.Background())
	require.Error(t, err)
	assert.ErrorContains(t, err, "decode config")
	assert.NotContains(t, err.Error(), "no backend configured")
}

func TestLoadGatewayConfigSeparatesMissingFromUndecodable(t *testing.T) {
	f := caNewEnv(t)
	cfgPath := filepath.Join(f.configDir, "config.json")
	t.Setenv("KEYLATCH_CONFIG", cfgPath)

	cfg, err := loadGatewayConfig()
	require.NoError(t, err, "a missing file is the default config")
	assert.NotNil(t, cfg)

	require.NoError(t, os.WriteFile(cfgPath, []byte(`{"backend": `), 0o600))
	_, err = loadGatewayConfig()
	assert.ErrorContains(t, err, "decode config")
}

func TestGatewayConfigErrorsSayHowToRecover(t *testing.T) {
	f := caNewEnv(t)
	cfgPath := filepath.Join(f.configDir, "config.json")
	t.Setenv("KEYLATCH_CONFIG", cfgPath)

	require.NoError(t, os.WriteFile(cfgPath, []byte(`{"version":1}`), 0o600))
	if runtime.GOOS != "windows" { // Windows has no mode bits; its operator file is not checked for them.
		require.NoError(t, os.Chmod(cfgPath, 0o666))
		_, err := loadGatewayConfig()
		assert.ErrorContains(t, err, "chmod 600 "+shQuote(cfgPath))
		require.NoError(t, os.Chmod(cfgPath, 0o600))
	}

	require.NoError(t, os.WriteFile(cfgPath, []byte(`{"version":1,"bogus":true}`), 0o600))
	_, err := loadGatewayConfig()
	assert.ErrorContains(t, err, "unknown field")
	assert.ErrorContains(t, err, "remove or correct that field")

	require.NoError(t, os.WriteFile(cfgPath, []byte(`{"version":99}`), 0o600))
	_, err = loadGatewayConfig()
	assert.ErrorContains(t, err, "upgrade keylatch")
}
