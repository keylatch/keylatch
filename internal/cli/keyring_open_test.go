package cli

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/keylatch/keylatch/internal/crypto/argon2"
	"github.com/keylatch/keylatch/internal/crypto/envelope"
	"github.com/keylatch/keylatch/internal/crypto/kek"
	"github.com/keylatch/keylatch/internal/crypto/keyring"
	"github.com/keylatch/keylatch/internal/llmcontext"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// noOSKeyring keeps a test from reaching a real Secret Service.
func noOSKeyring(t *testing.T) {
	t.Helper()
	t.Setenv("DBUS_SESSION_BUS_ADDRESS", "unix:path="+filepath.Join(t.TempDir(), "no-bus"))
	t.Setenv("XDG_RUNTIME_DIR", t.TempDir())
}

func TestConfigKeysRotateStartsANewTerm(t *testing.T) {
	f := caNewVault(t, envelope.XChaCha20Poly1305)
	prev := brokerInstalled
	brokerInstalled = func(llmcontext.Lookup) bool { return false }
	t.Cleanup(func() { brokerInstalled = prev })
	before, err := keyring.ReadHeader(f.krPath)
	require.NoError(t, err)

	out, errOut, err := caRun(t, nil, "config", "keys", "rotate")
	require.NoError(t, err, errOut)
	assert.Contains(t, out, "rotated to term")
	after, err := keyring.ReadHeader(f.krPath)
	require.NoError(t, err)
	assert.Greater(t, after.ActiveTerm, before.ActiveTerm)
}

func TestConfigKeysRotateWithoutAKeyringFails(t *testing.T) {
	caNewEnv(t)
	prev := brokerInstalled
	brokerInstalled = func(llmcontext.Lookup) bool { return false }
	t.Cleanup(func() { brokerInstalled = prev })

	_, _, err := caRun(t, nil, "config", "keys", "rotate")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "rotate-term")
}

func TestOpenKeyringAtReportsWhatIsMissing(t *testing.T) {
	f := caNewVault(t, envelope.XChaCha20Poly1305)
	_, _, _, err := openKeyringAt(filepath.Join(f.root, "none.json"), true)
	assert.ErrorContains(t, err, "open keyring")

	// The identity on offer is not the one the keyring was wrapped under.
	caWriteIdentity(t, f.identity)
	_, _, _, err = openKeyringAt(f.krPath, false)
	assert.ErrorContains(t, err, "KEK type age-env")

	// A keyring with no salt cannot be opened by a passphrase either.
	require.NoError(t, os.WriteFile(f.krPath, []byte(`{"schema_version":2}`), 0o600))
	_, _, _, err = openKeyringAt(f.krPath, true)
	assert.ErrorContains(t, err, "no KEK available without a passphrase")
}

func TestOpenKeyringAtDoesNotAskForAPassphraseOfASealedKey(t *testing.T) {
	f := caNewVault(t, envelope.XChaCha20Poly1305)
	noOSKeyring(t)
	t.Setenv("KEYLATCH_AGE_IDENTITY", filepath.Join(f.root, "absent"))
	t.Setenv("KEYLATCH_KEYRING_IDENTITY_PATH", filepath.Join(f.root, "absent-too"))
	withInteractiveStdin(t, true)
	caSwapStdin(t, "a passphrase nobody set\n")

	_, _, _, err := openKeyringAt(f.krPath, true)
	require.Error(t, err)
	assert.ErrorContains(t, err, "sealed for the gateway service")
	assert.ErrorContains(t, err, sealedKeyDoc)
	assert.NotContains(t, err.Error(), "passphrase nobody")
}

func TestOpenKeyringAtFallsBackToAPassphraseOnStdin(t *testing.T) {
	f := caNewEnv(t)
	noOSKeyring(t)
	caWriteIdentity(t, f.identity)
	withInteractiveStdin(t, false)
	salt := make([]byte, 32)
	for i := range salt {
		salt[i] = byte(i + 1)
	}
	pass := "a stdin passphrase"
	k, err := kek.PassphraseKEK([]byte(pass), salt, argon2.Recommended2026)
	require.NoError(t, err)
	require.NoError(t, os.MkdirAll(filepath.Dir(f.krPath), 0o700))
	require.NoError(t, keyring.NewWithSalt(f.krPath, k, envelope.XChaCha20Poly1305, 0, salt))

	caSwapStdin(t, "not the passphrase\n")
	_, _, _, err = openKeyringAt(f.krPath, true)
	assert.ErrorContains(t, err, "open keyring")

	caSwapStdin(t, "")
	_, _, _, err = openKeyringAt(f.krPath, true)
	assert.Error(t, err, "an empty stdin supplies no passphrase")

	caSwapStdin(t, pass+"\n")
	kr, _, path, err := openKeyringAt(f.krPath, true)
	require.NoError(t, err)
	defer kr.Zero()
	assert.Equal(t, f.krPath, path)
}

func TestConfigKeysRotateReportsAKeyringThatCannotBeWritten(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("directory modes do not restrict this account")
	}
	f := caNewVault(t, envelope.XChaCha20Poly1305)
	prev := brokerInstalled
	brokerInstalled = func(llmcontext.Lookup) bool { return false }
	t.Cleanup(func() { brokerInstalled = prev })
	dir := filepath.Dir(f.krPath)
	before, err := keyring.ReadHeader(f.krPath)
	require.NoError(t, err)
	require.NoError(t, os.Chmod(dir, 0o500))
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })

	_, _, err = caRun(t, nil, "config", "keys", "rotate")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "rotate-term")
	require.NoError(t, os.Chmod(dir, 0o700))
	after, err := keyring.ReadHeader(f.krPath)
	require.NoError(t, err)
	assert.Equal(t, before.ActiveTerm, after.ActiveTerm)
}
