package cli

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keylatch/keylatch/internal/crypto/envelope"
	"github.com/keylatch/keylatch/internal/crypto/kek"
	"github.com/keylatch/keylatch/internal/crypto/keyring"
	"github.com/keylatch/keylatch/internal/oskeystore"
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

func TestVaultIdentityCheckJudgesAStoredValueAgainstTheReferencedKeyring(t *testing.T) {
	identity := bytes.Repeat([]byte{7}, 32)
	text := func(b []byte) []byte { return []byte(hex.EncodeToString(b)) }
	lookup := vaultFixture(t, checkedAccount, identity)
	check := vaultIdentityCheck(lookup)

	require.NoError(t, check(checkedAccount, text(identity)))

	planted := bytes.Repeat([]byte{9}, 32)
	for name, stored := range map[string][]byte{"does not decrypt": text(planted), "malformed": []byte("not-hex")} {
		err := check(checkedAccount, stored)
		require.ErrorIs(t, err, oskeystore.ErrRejected, name)
		assert.NotContains(t, err.Error(), string(stored), name)
	}

	require.ErrorIs(t, check("vault-ffffffffffffffff", text(identity)), kek.ErrIdentityOfAnotherVault)
	require.ErrorIs(t, vaultIdentityCheck(vaultFixture(t, "", identity))(checkedAccount, text(identity)), kek.ErrIdentityOfAnotherVault, "no reference")

	krPath := lookup("KEYLATCH_KEYRING_PATH")
	require.NoError(t, os.WriteFile(krPath, []byte(`{"schema_version":1,"kek_type":"bogus","salt":"AAAA"}`), 0o600))
	err := check(checkedAccount, text(identity))
	require.Error(t, err, "a keyring that does not open for a reason other than a wrong key")
	assert.NotErrorIs(t, err, oskeystore.ErrRejected)
	assert.NotErrorIs(t, err, kek.ErrIdentityOfAnotherVault)

	require.NoError(t, os.Remove(krPath))
	err = check(checkedAccount, text(planted))
	require.Error(t, err, "an unreadable keyring proves nothing about the value")
	assert.NotErrorIs(t, err, oskeystore.ErrRejected)
}

func TestRepairVaultIdentityReportsARemovedItemWithoutItsValue(t *testing.T) {
	prev := protectVaultIdentities
	t.Cleanup(func() { protectVaultIdentities = prev })
	protectVaultIdentities = func(context.Context, kek.IdentityCheck) (int, kek.IdentityReport, error) {
		return 0, kek.IdentityReport{Removed: []kek.RemovedIdentity{{Account: checkedAccount, Reason: "its value does not open the vault keyring"}},
			Kept: []kek.KeptIdentity{{Account: "vault-ffffffffffffffff", Reason: "it belongs to another vault or profile and was left as it is"}}}, nil
	}
	var stdout, stderr bytes.Buffer
	require.NoError(t, repairVaultIdentity(context.Background(), &stdout, &stderr, func(string) string { return "" }))
	assert.Contains(t, stdout.String(), "removed vault identity item "+checkedAccount+": its value does not open the vault keyring")
	assert.Contains(t, stdout.String(), "docs/backends/file.md#restoring-the-vault-identity")
	assert.Contains(t, stdout.String(), "kept vault identity item vault-ffffffffffffffff: it belongs to another vault or profile")
}
