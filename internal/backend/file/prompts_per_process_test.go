//go:build !fips && keylatch_testhooks

package file_test

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keylatch/keylatch/internal/backend/file"
	"github.com/keylatch/keylatch/internal/crypto/kek"
	"github.com/keylatch/keylatch/internal/oskeystore"
	"github.com/keylatch/keylatch/internal/oskeystore/oskeystoretest"
)

type promptWorld struct {
	dir      string
	lookup   func(string) string
	keychain *oskeystoretest.Fake
	extra    map[string]string
}

// newPromptWorld lays out an age-env keyring whose identity reference names store, in a macOS keychain
// that holds the identity behind a password dialog.
func newPromptWorld(t *testing.T, store string) *promptWorld {
	t.Helper()
	dir := t.TempDir()
	w := &promptWorld{dir: dir, extra: map[string]string{}}
	plain, protected := oskeystoretest.NewPair()
	require.NoError(t, protected.Set(context.Background(), oskeystore.ServiceProtectedVaultIdentity, "vault-0123456789abcdef", []byte("00")))
	protected.PromptOnRead(oskeystore.Item{Service: oskeystore.ServiceProtectedVaultIdentity, Account: "vault-0123456789abcdef"})
	t.Cleanup(kek.SimulateMacKeychain(plain, protected))
	w.keychain = protected

	identity := filepath.Join(dir, "identity")
	bkWriteIdentity(t, filepath.Join(dir, "kek-source"), "test-identity-qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq")
	bkAgeKeyring(t, filepath.Join(dir, "keyring.json"), filepath.Join(dir, "kek-source"))
	require.NoError(t, os.WriteFile(identity+".keyring", []byte(`{"store":"`+store+`","account":"vault-0123456789abcdef"}`), 0o600))
	w.lookup = func(name string) string {
		switch name {
		case "KEYLATCH_KEYRING_PATH":
			return filepath.Join(dir, "keyring.json")
		case "KEYLATCH_KEYRING_IDENTITY_PATH":
			return identity
		}
		return w.extra[name]
	}
	return w
}

func TestPromptsPerProcess(t *testing.T) {
	t.Run("an identity held in the password-on-read macOS item", func(t *testing.T) {
		w := newPromptWorld(t, "macos-keychain")
		assert.True(t, file.PromptsPerProcess(w.lookup))
		assert.Zero(t, w.keychain.Prompts(), "deciding must not show the dialog")
		assert.Zero(t, w.keychain.ValueReads(), "deciding must not read the identity")
	})
	t.Run("an identity held in another store", func(t *testing.T) {
		w := newPromptWorld(t, "secret-service")
		assert.False(t, file.PromptsPerProcess(w.lookup))
	})
	t.Run("an operator-supplied identity file", func(t *testing.T) {
		w := newPromptWorld(t, "macos-keychain")
		w.extra["KEYLATCH_AGE_IDENTITY"] = filepath.Join(w.dir, "kek-source")
		assert.False(t, file.PromptsPerProcess(w.lookup))
	})
	t.Run("no identity reference", func(t *testing.T) {
		w := newPromptWorld(t, "macos-keychain")
		require.NoError(t, os.Remove(filepath.Join(w.dir, "identity.keyring")))
		assert.False(t, file.PromptsPerProcess(w.lookup))
	})
	t.Run("a malformed identity reference", func(t *testing.T) {
		w := newPromptWorld(t, "macos-keychain")
		require.NoError(t, os.WriteFile(filepath.Join(w.dir, "identity.keyring"), []byte("{"), 0o600))
		assert.False(t, file.PromptsPerProcess(w.lookup))
	})
	t.Run("no keyring", func(t *testing.T) {
		w := newPromptWorld(t, "macos-keychain")
		require.NoError(t, os.Remove(filepath.Join(w.dir, "keyring.json")))
		assert.False(t, file.PromptsPerProcess(w.lookup))
	})
}
