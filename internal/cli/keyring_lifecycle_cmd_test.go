package cli

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/keylatch/keylatch/internal/crypto/keyring"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func caReadKeyringFile(t *testing.T, path string) keyring.KeyringFile {
	t.Helper()
	data, err := os.ReadFile(path)
	require.NoError(t, err)
	var kf keyring.KeyringFile
	require.NoError(t, json.Unmarshal(data, &kf))
	return kf
}

func TestBuildKEKPassphraseNeedsSaltedKeyring(t *testing.T) {
	f := caNewEnv(t)
	_, err := buildKEK(t.Context(), "passphrase")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "read keyring for salt")

	require.NoError(t, os.MkdirAll(filepath.Dir(f.krPath), 0o700))
	require.NoError(t, os.WriteFile(f.krPath, []byte("{"), 0o600))
	_, err = buildKEK(t.Context(), "")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "parse keyring")

	require.NoError(t, os.WriteFile(f.krPath, []byte(`{"schema_version":2}`), 0o600))
	_, err = buildKEK(t.Context(), "passphrase")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "keyring file missing salt")

	caSwapStdin(t, "")
	_, err = buildKEKWithSalt(t.Context(), "passphrase", nil)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "read passphrase")

	caSwapStdin(t, "pw")
	_, err = buildKEKWithSalt(t.Context(), "passphrase", nil)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "salt must not be empty")
}

func TestBuildKEKAgeEnvLoadsSaltFromKeyring(t *testing.T) {
	f := caNewEnv(t)
	_, err := buildKEK(t.Context(), "age-env")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "age-env: read keyring for salt")

	require.NoError(t, os.MkdirAll(filepath.Dir(f.krPath), 0o700))
	require.NoError(t, os.WriteFile(f.krPath, []byte("["), 0o600))
	_, err = buildKEK(t.Context(), "age-env")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "age-env: parse keyring")
}
