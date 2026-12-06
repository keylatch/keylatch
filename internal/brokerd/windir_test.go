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
	const sid = "S-1-5-21-1-2-3-1001"
	writePresenceKey(t, dir, sid)
	owners := map[string]string{}
	keys := DirKeys{
		Dir: dir, NameOf: func(uint32) (string, bool) { return sid, true },
		CheckOwner: func(p string) error { return vetOwnedByAdmin(p, false, owners["dir"]) },
		// The reader checks the owner of the file it reads, as the Windows one does
		// on its open handle.
		ReadKey: func(p string) ([]byte, error) {
			if err := vetOwnedByAdmin(p, false, owners["key"]); err != nil {
				return nil, err
			}
			return os.ReadFile(p)
		},
	}

	// The directory and the key are an administrator's: the key is used.
	owners["dir"], owners["key"] = sidAdminsGroup, sidAdminsGroup
	_, err := keys.PresenceKey(1)
	require.NoError(t, err)

	// A key a standard user planted in an administrator's directory is not.
	owners["key"] = sid
	_, err = keys.PresenceKey(1)
	require.Error(t, err)
	assert.False(t, errors.Is(err, ErrNoPresenceKey))
	assert.Contains(t, err.Error(), "not used")

	// Nor is any key in a directory the user owns, whoever owns the file.
	owners["dir"], owners["key"] = sid, sidAdminsGroup
	_, err = keys.PresenceKey(1)
	require.Error(t, err)

	// A key that cannot be looked at, other than for being absent, is not trusted.
	owners["dir"] = sidAdminsGroup
	failing := keys
	failing.ReadKey = func(string) ([]byte, error) { return nil, os.ErrPermission }
	_, err = failing.PresenceKey(1)
	require.Error(t, err)
	assert.False(t, errors.Is(err, ErrNoPresenceKey))

	// A user without a key is still told there is none.
	other := DirKeys{Dir: dir, NameOf: func(uint32) (string, bool) { return "S-1-5-21-9", true }, CheckOwner: func(string) error { return nil }, ReadKey: os.ReadFile}
	_, err = other.PresenceKey(2)
	assert.ErrorIs(t, err, ErrNoPresenceKey)
}

func TestVetAdminDirACLAcceptsTheInstallsDescriptorAndRefusesTheRest(t *testing.T) {
	const svc = "S-1-5-80-9"
	const dir = `C:\ProgramData\keylatch-admin`
	ours := []aceFacts{{sidLocalSystem, 0x1f01ff, false}, {sidAdminsGroup, 0x1f01ff, false}, {svc, 0x1200a9, false}}
	require.NoError(t, vetAdminDirACL(dir, sidAdminsGroup, true, ours, svc))

	err := vetAdminDirACL(dir, sidAdminsGroup, true, append(ours, aceFacts{"S-1-5-32-545", 0x1200a9, false}), svc)
	require.Error(t, err, "Users may not even read it")
	assert.Contains(t, err.Error(), "S-1-5-32-545")

	err = vetAdminDirACL(dir, sidAdminsGroup, true, append(ours, aceFacts{"S-1-5-21-1-2-3-1001", 0x1f01ff, false}), svc)
	require.Error(t, err, "a user with full control")

	require.Error(t, vetAdminDirACL(dir, sidAdminsGroup, true, []aceFacts{{svc, 0x1f01ff, false}}, svc), "the service may read, not change")
	require.NoError(t, vetAdminDirACL(dir, sidAdminsGroup, true, append(ours, aceFacts{"S-1-5-32-545", 0x1f01ff, true}), svc), "an entry that is only for what is inside does not apply to the directory")
	require.Error(t, vetAdminDirACL(dir, sidAdminsGroup, false, ours, svc), "inherited permissions")
	require.Error(t, vetAdminDirACL(dir, "S-1-5-21-1-2-3-1001", true, ours, svc), "a standard user owns it")
}

func TestADirectoryThatIsCheckedButReadByPathIsNotUsed(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "presence")
	writePresenceKey(t, dir, "k")
	keys := DirKeys{Dir: dir, NameOf: func(uint32) (string, bool) { return "k", true }, CheckOwner: func(string) error { return nil }}
	_, err := keys.PresenceKey(1)
	require.Error(t, err)
	assert.False(t, errors.Is(err, ErrNoPresenceKey))
}
