package cli

import (
	"encoding/json"
	"os"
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

func TestBuildKEKWithSaltOnlyKnowsThePassphraseSpec(t *testing.T) {
	_, err := buildKEKWithSalt(t.Context(), "keychain", []byte("salt"))
	require.Error(t, err)
	assert.Contains(t, err.Error(), `unsupported KEK spec: "keychain"`)

	caSwapStdin(t, "")
	_, err = buildKEKWithSalt(t.Context(), "passphrase", nil)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "read passphrase")

	caSwapStdin(t, "pw")
	_, err = buildKEKWithSalt(t.Context(), "passphrase", nil)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "salt must not be empty")

	caSwapStdin(t, "a pipe passphrase\n")
	k, err := buildKEKWithSalt(t.Context(), "", make([]byte, 32))
	require.NoError(t, err)
	assert.NotNil(t, k)
}
