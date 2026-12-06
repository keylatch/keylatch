package cli

import (
	"context"
	"encoding/json"
	"os"
	"os/user"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/keylatch/keylatch/internal/backend/file"
	"github.com/keylatch/keylatch/internal/crypto/envelope"
	"github.com/keylatch/keylatch/internal/crypto/keyring"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestRotateCipherRejectsUnknownAlgorithm(t *testing.T) {
	newMigrateVault(t, envelope.XChaCha20Poly1305)
	_, err := runMigrate(t, "rot13")
	require.Error(t, err)
	assert.Contains(t, err.Error(), `unknown algorithm "rot13"`)
}

func TestRotateCipherNoopWhenAlreadyOnTarget(t *testing.T) {
	v := newMigrateVault(t, envelope.XChaCha20Poly1305)
	v.rotate(t, "kept")
	out, err := runMigrate(t, envelope.XChaCha20Poly1305)
	require.NoError(t, err)
	assert.Contains(t, out, "already using algorithm")
	assert.Equal(t, envelope.XChaCha20Poly1305, v.keyringAlgorithm(t))
}

func TestRotateCipherEmptyVaultOnlySwitchesAlgorithm(t *testing.T) {
	v := newMigrateVault(t, envelope.XChaCha20Poly1305)
	out, err := runMigrate(t, envelope.AES256GCM)
	require.NoError(t, err)
	assert.Contains(t, out, "no values to migrate; keyring algorithm updated")
	assert.Equal(t, envelope.AES256GCM, v.keyringAlgorithm(t))
	data, err := os.ReadFile(v.krPath)
	require.NoError(t, err)
	assert.Contains(t, string(data), "gcm_state")
}

func TestRotateCipherReencryptsEveryVersion(t *testing.T) {
	for _, tc := range []struct{ from, to envelope.Algorithm }{
		{envelope.XChaCha20Poly1305, envelope.AES256GCM},
		{envelope.AES256GCM, envelope.XChaCha20Poly1305},
	} {
		t.Run(string(tc.from)+" to "+string(tc.to), func(t *testing.T) {
			v := newMigrateVault(t, tc.from)
			v.rotate(t, "first-value")
			v.rotate(t, "second-value")
			oldCT, err := os.ReadFile(valuePath(v.vaultDir, migrateTestPath, 2))
			require.NoError(t, err)

			out, err := runMigrate(t, tc.to)
			require.NoError(t, err, out)
			assert.Contains(t, out, "created new DEK term")
			assert.Contains(t, out, "migration complete: 2 value(s) re-encrypted")
			assert.Equal(t, tc.to, v.keyringAlgorithm(t))

			newCT, err := os.ReadFile(valuePath(v.vaultDir, migrateTestPath, 2))
			require.NoError(t, err)
			assert.NotEqual(t, oldCT, newCT, "the ciphertext must be rewritten")
			assert.Equal(t, "first-value", v.readVersion(t, 1))
			assert.Equal(t, "second-value", v.readVersion(t, 2))
			assert.NotContains(t, string(newCT), "second-value")
		})
	}
}

func TestRotateCipherSkipsDestroyedAndMissingVersions(t *testing.T) {
	v := newMigrateVault(t, envelope.XChaCha20Poly1305)
	v.rotate(t, "one")
	v.rotate(t, "two")
	v.rotate(t, "three")
	// Version 1 loses its ciphertext, version 2 is marked destroyed.
	require.NoError(t, os.Remove(valuePath(v.vaultDir, migrateTestPath, 1)))
	fb, err := file.Open(file.Options{Dir: v.vaultDir})
	require.NoError(t, err)
	m, err := fb.GetMeta(context.Background(), migrateTestPath)
	require.NoError(t, err)
	require.Len(t, m.Versions, 3)
	now := time.Now().UTC()
	m.Versions[1].DestroyedAt = &now
	require.NoError(t, fb.SetMeta(context.Background(), migrateTestPath, m))

	out, err := runMigrate(t, envelope.AES256GCM)
	require.NoError(t, err, out)
	assert.Contains(t, out, "migration complete: 1 value(s) re-encrypted")
	assert.Equal(t, "three", v.readVersion(t, 3))
}

func TestRotateCipherUnreadableVersionChangesNothing(t *testing.T) {
	cases := map[string]func(t *testing.T, ct string){
		"corrupt ciphertext": func(t *testing.T, ct string) {
			data, err := os.ReadFile(ct)
			require.NoError(t, err)
			data[0] ^= 0xff
			require.NoError(t, os.WriteFile(ct, data, 0o600))
		},
		"missing nonce": func(t *testing.T, ct string) { require.NoError(t, os.Remove(ct+".nonce")) },
		"bad binding": func(t *testing.T, ct string) {
			require.NoError(t, os.WriteFile(ct+versionBindingSuffix, []byte("{"), 0o600))
		},
	}
	for name, damage := range cases {
		t.Run(name, func(t *testing.T) {
			v := newMigrateVault(t, envelope.XChaCha20Poly1305)
			v.rotate(t, "good")
			damage(t, valuePath(v.vaultDir, migrateTestPath, 1))
			before, err := os.ReadFile(v.krPath)
			require.NoError(t, err)

			out, err := runMigrate(t, envelope.AES256GCM)
			require.Error(t, err, out)
			assert.Contains(t, err.Error(), "nothing was changed")
			after, err := os.ReadFile(v.krPath)
			require.NoError(t, err)
			assert.Equal(t, before, after, "the keyring must be untouched")
		})
	}
}

func TestRotateCipherWithoutKeyringFails(t *testing.T) {
	v := newMigrateVault(t, envelope.XChaCha20Poly1305)
	require.NoError(t, os.Remove(v.krPath))
	_, err := runMigrate(t, envelope.AES256GCM)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "config keys rotate")
}

func TestRotateCipherRollsBackWhenWritesFail(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("directory permissions do not block writes on Windows")
	}
	if u, err := user.Current(); err == nil && u.Uid == "0" {
		t.Skip("root ignores directory permissions")
	}
	v := newMigrateVault(t, envelope.XChaCha20Poly1305)
	v.rotate(t, "alpha")
	dir := filepath.Dir(valuePath(v.vaultDir, migrateTestPath, 1))
	require.NoError(t, os.Chmod(dir, 0o500))
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })

	out, err := runMigrate(t, envelope.AES256GCM)
	require.Error(t, err, out)
	assert.Contains(t, err.Error(), "write new ciphertext")
	assert.Contains(t, out, "rolling back 1 value(s)")
	assert.Contains(t, out, "rollback could not restore")
	assert.Equal(t, envelope.XChaCha20Poly1305, v.keyringAlgorithm(t), "the keyring algorithm stays")
	require.NoError(t, os.Chmod(dir, 0o700))
	assert.Equal(t, "alpha", v.readVersion(t, 1))
}

func TestEnsureGCMCounterIsIdempotent(t *testing.T) {
	v := newMigrateVault(t, envelope.XChaCha20Poly1305)
	require.NoError(t, ensureGCMCounter(v.krPath, 2))
	require.NoError(t, ensureGCMCounter(v.krPath, 2))
	data, err := os.ReadFile(v.krPath)
	require.NoError(t, err)
	var kf keyring.KeyringFile
	require.NoError(t, json.Unmarshal(data, &kf))
	require.NotNil(t, kf.GCMState)
	assert.Contains(t, kf.GCMState.PerTerm, 2)

	assert.ErrorContains(t, ensureGCMCounter(filepath.Join(t.TempDir(), "none.json"), 1), "read keyring")
	bad := filepath.Join(t.TempDir(), "bad.json")
	require.NoError(t, os.WriteFile(bad, []byte("{"), 0o600))
	assert.ErrorContains(t, ensureGCMCounter(bad, 1), "parse keyring")
}

func TestRotateCipherStopsWhenTheKeyringCannotBeWritten(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("directory permissions do not block writes on Windows")
	}
	if u, err := user.Current(); err == nil && u.Uid == "0" {
		t.Skip("root ignores directory permissions")
	}
	for _, tc := range []struct {
		name    string
		seed    bool
		wantErr string
	}{
		{"vault with values", true, "rotate term"},
		{"empty vault", false, "update keyring algorithm"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			v := newMigrateVault(t, envelope.XChaCha20Poly1305)
			if tc.seed {
				v.rotate(t, "alpha")
			}
			dir := filepath.Dir(v.krPath)
			require.NoError(t, os.Chmod(dir, 0o500))
			t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })

			out, err := runMigrate(t, envelope.AES256GCM)
			require.Error(t, err, out)
			assert.Contains(t, err.Error(), tc.wantErr)
			require.NoError(t, os.Chmod(dir, 0o700))
			assert.Equal(t, envelope.XChaCha20Poly1305, v.keyringAlgorithm(t))
			if tc.seed {
				assert.Equal(t, "alpha", v.readVersion(t, 1))
			}
		})
	}
}

func TestRotateCipherReportsAVaultItCannotOpen(t *testing.T) {
	v := newMigrateVault(t, envelope.XChaCha20Poly1305)
	blocker := filepath.Join(t.TempDir(), "not-a-directory")
	require.NoError(t, os.WriteFile(blocker, []byte("x"), 0o600))
	t.Setenv("KEYLATCH_VAULT_PATH", blocker)
	t.Setenv("KEYLATCH_DATA_DIR", blocker)

	out, err := runMigrate(t, envelope.AES256GCM)
	require.Error(t, err, out)
	assert.Contains(t, err.Error(), "open backend")
	assert.Equal(t, envelope.XChaCha20Poly1305, v.keyringAlgorithm(t))
}

func TestRotateCipherReportsMetadataItCannotReadOrUpdate(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("file modes do not block access on Windows")
	}
	if u, err := user.Current(); err == nil && u.Uid == "0" {
		t.Skip("root ignores file modes")
	}
	metaDir := func(v *migrateVault) string { return filepath.Join(v.vaultDir, "metadata") }

	t.Run("unreadable record", func(t *testing.T) {
		v := newMigrateVault(t, envelope.XChaCha20Poly1305)
		v.rotate(t, "alpha")
		var record string
		require.NoError(t, filepath.WalkDir(metaDir(v), func(p string, d os.DirEntry, err error) error {
			if err == nil && !d.IsDir() && filepath.Ext(p) == ".json" {
				record = p
			}
			return err
		}))
		require.NotEmpty(t, record)
		require.NoError(t, os.Chmod(record, 0o000))
		t.Cleanup(func() { _ = os.Chmod(record, 0o600) })

		out, err := runMigrate(t, envelope.AES256GCM)
		require.Error(t, err, out)
		assert.Contains(t, err.Error(), "list metadata")
		assert.Equal(t, envelope.XChaCha20Poly1305, v.keyringAlgorithm(t))
	})

	t.Run("metadata cannot be updated", func(t *testing.T) {
		v := newMigrateVault(t, envelope.XChaCha20Poly1305)
		v.rotate(t, "alpha")
		var dirs []string
		require.NoError(t, filepath.WalkDir(metaDir(v), func(p string, d os.DirEntry, err error) error {
			if err == nil && d.IsDir() {
				dirs = append(dirs, p)
			}
			return err
		}))
		for _, d := range dirs {
			require.NoError(t, os.Chmod(d, 0o500))
		}
		t.Cleanup(func() {
			for _, d := range dirs {
				_ = os.Chmod(d, 0o700)
			}
		})

		out, err := runMigrate(t, envelope.AES256GCM)
		require.Error(t, err, out)
		assert.Contains(t, err.Error(), "update metadata")
		assert.Contains(t, out, "rolling back 1 value(s)")
		assert.Equal(t, envelope.XChaCha20Poly1305, v.keyringAlgorithm(t))
		assert.Equal(t, "alpha", v.readVersion(t, 1), "the value is readable again after the rollback")
	})
}
