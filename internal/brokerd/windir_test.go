package brokerd

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestVetOwnedByAdminRefusesLinksAndForeignOwners(t *testing.T) {
	require.NoError(t, vetOwnedByAdmin(`C:\ProgramData\keylatch-admin`, false, sidAdminsGroup))
	require.NoError(t, vetOwnedByAdmin(`C:\ProgramData\keylatch-admin`, false, sidLocalSystem))

	err := vetOwnedByAdmin(`C:\ProgramData\keylatch-admin`, true, sidAdminsGroup)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "junction")

	err = vetOwnedByAdmin(`C:\ProgramData\keylatch-admin`, false, "S-1-5-21-1-2-3-1001")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "S-1-5-21-1-2-3-1001")
	assert.Contains(t, err.Error(), "not by the Administrators or SYSTEM")

	require.Error(t, vetOwnedByAdmin("x", false, "unknown"))
}

func writePresenceKey(t *testing.T, dir, name string) {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	der, err := x509.MarshalPKIXPublicKey(&k.PublicKey)
	require.NoError(t, err)
	require.NoError(t, os.MkdirAll(dir, 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(dir, name+".pem"), pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}), 0o644))
}

func TestPresenceKeyOfAForeignOwnerIsNotUsed(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "presence")
	writePresenceKey(t, dir, "S-1-5-21-1-2-3-1001")
	owners := map[string]string{}
	keys := DirKeys{Dir: dir, NameOf: func(uint32) (string, bool) { return "S-1-5-21-1-2-3-1001", true }, CheckOwner: func(p string) error {
		return vetOwnedByAdmin(p, false, owners[filepath.Base(p)])
	}}

	// The directory and the key are an administrator's: the key is used.
	owners["presence"], owners["S-1-5-21-1-2-3-1001.pem"] = sidAdminsGroup, sidAdminsGroup
	_, err := keys.PresenceKey(1)
	require.NoError(t, err)

	// A key a standard user planted in an administrator's directory is not.
	owners["S-1-5-21-1-2-3-1001.pem"] = "S-1-5-21-1-2-3-1001"
	_, err = keys.PresenceKey(1)
	require.Error(t, err)
	assert.False(t, errors.Is(err, ErrNoPresenceKey))
	assert.Contains(t, err.Error(), "not used")

	// Nor is any key in a directory the user owns, whoever owns the file.
	owners["presence"], owners["S-1-5-21-1-2-3-1001.pem"] = "S-1-5-21-1-2-3-1001", sidAdminsGroup
	_, err = keys.PresenceKey(1)
	require.Error(t, err)

	// A user without a key is still told there is none.
	other := DirKeys{Dir: dir, NameOf: func(uint32) (string, bool) { return "S-1-5-21-9", true }, CheckOwner: func(string) error { return nil }}
	_, err = other.PresenceKey(2)
	assert.ErrorIs(t, err, ErrNoPresenceKey)
}
