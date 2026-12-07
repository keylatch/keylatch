package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/keylatch/keylatch/internal/backend/file"
	"github.com/keylatch/keylatch/internal/crypto/envelope"
	vmeta "github.com/keylatch/keylatch/internal/vault/meta"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSnapshotVersionReportsWhatIsMissing(t *testing.T) {
	dir := t.TempDir()
	ct := filepath.Join(dir, "1")
	_, err := snapshotVersion(storedVersion{ctPath: ct})
	assert.Error(t, err, "no ciphertext")

	require.NoError(t, os.WriteFile(ct, []byte("ct"), 0o600))
	_, err = snapshotVersion(storedVersion{ctPath: ct})
	assert.Error(t, err, "no nonce")

	require.NoError(t, os.WriteFile(ct+".nonce", []byte("n"), 0o600))
	b, err := snapshotVersion(storedVersion{ctPath: ct})
	require.NoError(t, err)
	assert.Equal(t, "ct", string(b.ct))
	assert.Equal(t, "n", string(b.nonce))
	assert.Nil(t, b.binding, "no sidecar is recorded as nil so rollback removes the one it creates")

	require.NoError(t, os.Mkdir(ct+versionBindingSuffix, 0o700))
	_, err = snapshotVersion(storedVersion{ctPath: ct})
	assert.Error(t, err, "an unreadable sidecar is not the same as none")
}

func TestReadStoredVersionsReportsEachFailure(t *testing.T) {
	v := newMigrateVault(t, envelope.XChaCha20Poly1305)
	v.rotate(t, "alpha")
	kr, _, _, err := openKeyringFromEnv()
	require.NoError(t, err)
	defer kr.Zero()
	fb, err := file.Open(file.Options{Dir: v.vaultDir})
	require.NoError(t, err)
	metas, err := fb.ListMeta(context.Background(), "")
	require.NoError(t, err)
	require.Len(t, metas, 1)
	ct := valuePath(v.vaultDir, migrateTestPath, 1)

	items, err := readStoredVersions(v.vaultDir, metas, kr)
	require.NoError(t, err)
	require.Len(t, items, 1)
	assert.Equal(t, "alpha", string(items[0].plaintext))

	t.Run("unknown key term", func(t *testing.T) {
		bad := cloneMetas(metas)
		require.NoError(t, os.WriteFile(ct+versionBindingSuffix, []byte(`{"key_term":99,"algorithm":"xchacha20-poly1305"}`), 0o600))
		t.Cleanup(func() { restoreBinding(t, ct, v, items) })
		_, err := readStoredVersions(v.vaultDir, bad, kr)
		assert.ErrorContains(t, err, "get DEK")
	})
	t.Run("sidecar is not a file", func(t *testing.T) {
		require.NoError(t, os.Remove(ct+versionBindingSuffix))
		require.NoError(t, os.Mkdir(ct+versionBindingSuffix, 0o700))
		t.Cleanup(func() {
			require.NoError(t, os.Remove(ct+versionBindingSuffix))
			restoreBinding(t, ct, v, items)
		})
		_, err := readStoredVersions(v.vaultDir, cloneMetas(metas), kr)
		assert.ErrorContains(t, err, "read binding")
	})
	t.Run("nonce missing", func(t *testing.T) {
		nonce, readErr := os.ReadFile(ct + ".nonce")
		require.NoError(t, readErr)
		require.NoError(t, os.Remove(ct+".nonce"))
		t.Cleanup(func() { require.NoError(t, os.WriteFile(ct+".nonce", nonce, 0o600)) })
		_, err := readStoredVersions(v.vaultDir, cloneMetas(metas), kr)
		assert.ErrorContains(t, err, "read nonce")
	})
	t.Run("ciphertext is not a file", func(t *testing.T) {
		data, readErr := os.ReadFile(ct)
		require.NoError(t, readErr)
		require.NoError(t, os.Remove(ct))
		require.NoError(t, os.Mkdir(ct, 0o700))
		t.Cleanup(func() {
			require.NoError(t, os.Remove(ct))
			require.NoError(t, os.WriteFile(ct, data, 0o600))
		})
		_, err := readStoredVersions(v.vaultDir, cloneMetas(metas), kr)
		assert.ErrorContains(t, err, "read ")
	})
}

func cloneMetas(in []vmeta.Meta) []vmeta.Meta {
	out := make([]vmeta.Meta, len(in))
	for i, m := range in {
		m.Versions = slices.Clone(m.Versions)
		out[i] = m
	}
	return out
}

func restoreBinding(t *testing.T, ct string, v *migrateVault, items []storedVersion) {
	t.Helper()
	data, err := json.Marshal(items[0].binding)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(ct+versionBindingSuffix, data, 0o600))
}

func TestRollbackCountsWhatItCannotRestore(t *testing.T) {
	v := newMigrateVault(t, envelope.XChaCha20Poly1305)
	v.rotate(t, "alpha")
	fb, err := file.Open(file.Options{Dir: v.vaultDir})
	require.NoError(t, err)
	metas, err := fb.ListMeta(context.Background(), "")
	require.NoError(t, err)

	dir := t.TempDir()
	blocker := filepath.Join(dir, "blocker")
	require.NoError(t, os.WriteFile(blocker, nil, 0o600))
	ok := filepath.Join(dir, "ok")
	require.NoError(t, os.MkdirAll(ok+versionBindingSuffix, 0o700))

	var errOut bytes.Buffer
	cmd := NewRootCommand()
	cmd.SetErr(&errOut)
	sentinel := assert.AnError
	got := rollback(cmd, fb, context.Background(), []migrateBackup{
		{ctPath: filepath.Join(blocker, "x"), ct: []byte("c"), nonce: []byte("n")}, // parent is a file
		{ctPath: ok, ct: []byte("c"), nonce: []byte("n"), binding: []byte("{}")},   // sidecar path is a directory
	}, []vmeta.Meta{{Path: "../escape"}, metas[0]}, sentinel)
	assert.Equal(t, sentinel, got)
	assert.Contains(t, errOut.String(), "rolling back 2 value(s)")
	assert.Contains(t, errOut.String(), "rollback could not restore 3 file(s)")
	data, err := os.ReadFile(ok)
	require.NoError(t, err)
	assert.Equal(t, "c", string(data), "what can be restored is restored")
}
