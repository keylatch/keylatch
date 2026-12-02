package cli

import (
	"bytes"
	"context"
	"crypto/rand"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keylatch/keylatch/internal/crypto/envelope"
	"github.com/keylatch/keylatch/internal/crypto/kek"
	"github.com/keylatch/keylatch/internal/crypto/keyring"
)

const checkedAccount = "vault-0123456789abcdef"

// vaultFixture writes a keyring opened by identity and a reference naming account, and returns the lookup.
func vaultFixture(t *testing.T, account string, identity []byte) func(string) string {
	t.Helper()
	dir := t.TempDir()
	salt := make([]byte, 32)
	_, err := rand.Read(salt)
	require.NoError(t, err)
	k, err := kek.IdentityKEK(identity, salt)
	require.NoError(t, err)
	krPath := filepath.Join(dir, "keyring.json")
	require.NoError(t, keyring.NewWithSalt(krPath, k, envelope.XChaCha20Poly1305, 0, salt))
	idPath := filepath.Join(dir, "identity")
	if account != "" {
		require.NoError(t, os.WriteFile(idPath+".keyring", []byte(`{"store":"macos-keychain","account":"`+account+`"}`), 0o600))
	}
	return func(name string) string {
		switch name {
		case "KEYLATCH_KEYRING_PATH":
			return krPath
		case "KEYLATCH_KEYRING_IDENTITY_PATH":
			return idPath
		}
		return ""
	}
}

func TestVaultIdentityCheckAcceptsOnlyAValueThatOpensTheReferencedKeyring(t *testing.T) {
	identity := bytes.Repeat([]byte{7}, 32)
	lookup := vaultFixture(t, checkedAccount, identity)
	check := vaultIdentityCheck(lookup)

	require.NoError(t, check(checkedAccount, identity))

	planted := bytes.Repeat([]byte{9}, 32)
	err := check(checkedAccount, planted)
	require.Error(t, err)
	assert.NotContains(t, err.Error(), string(planted))

	require.Error(t, check("vault-ffffffffffffffff", identity), "the reference names another account")
	require.Error(t, vaultIdentityCheck(vaultFixture(t, "", identity))(checkedAccount, identity), "no reference")
}

func TestRepairVaultIdentityReportsARemovedItemWithoutItsValue(t *testing.T) {
	prev := protectVaultIdentities
	t.Cleanup(func() { protectVaultIdentities = prev })
	protectVaultIdentities = func(context.Context, kek.IdentityCheck) (int, []kek.RemovedIdentity, error) {
		return 0, []kek.RemovedIdentity{{Account: checkedAccount, Reason: "its value does not open the vault keyring"}}, nil
	}
	var stdout, stderr bytes.Buffer
	require.NoError(t, repairVaultIdentity(context.Background(), &stdout, &stderr, func(string) string { return "" }))
	assert.Contains(t, stdout.String(), "removed vault identity item "+checkedAccount+": its value does not open the vault keyring")
	assert.Contains(t, stdout.String(), "docs/backends/file.md#restoring-the-vault-identity")
}
