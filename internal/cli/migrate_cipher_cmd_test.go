package cli

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/keylatch/keylatch/internal/crypto/envelope"
	"github.com/spf13/cobra"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestMigrateRollbackRestoresBackups(t *testing.T) {
	f := caNewEnv(t)
	p := valuePath(f.vaultDir, caPath, 3)
	assert.Equal(t, filepath.Join(f.vaultDir, "values", "default", "ai", "openrouter", "api_key", "3"), p)
	require.NoError(t, atomicWriteCLI(p, []byte("new-ct")))
	require.NoError(t, atomicWriteCLI(p+".nonce", []byte("new-nonce")))

	cmd := &cobra.Command{}
	var errOut bytes.Buffer
	cmd.SetErr(&errOut)
	origErr := assert.AnError
	err := rollback(cmd, nil, context.Background(),
		[]migrateBackup{{ctPath: p, ct: []byte("old-ct"), nonce: []byte("old-nonce")}}, nil, origErr)
	assert.ErrorIs(t, err, origErr)
	assert.Contains(t, errOut.String(), "rolling back 1 value(s)")

	ct, err := os.ReadFile(p)
	require.NoError(t, err)
	assert.Equal(t, "old-ct", string(ct))
	nonce, err := os.ReadFile(p + ".nonce")
	require.NoError(t, err)
	assert.Equal(t, "old-nonce", string(nonce))
	info, err := os.Stat(p)
	require.NoError(t, err)
	if runtime.GOOS != "windows" {
		assert.Equal(t, os.FileMode(0o600), info.Mode().Perm())
	}
}

func TestMigrateFileHelpersReportErrors(t *testing.T) {
	dir := t.TempDir()
	blocker := filepath.Join(dir, "blocker")
	require.NoError(t, os.WriteFile(blocker, nil, 0o600))
	assert.Error(t, atomicWriteCLI(filepath.Join(blocker, "x", "y"), []byte("v")))

	assert.ErrorContains(t, updateKeyringAlgorithm(filepath.Join(dir, "missing.json"), envelope.AES256GCM), "read keyring")
	bad := filepath.Join(dir, "bad.json")
	require.NoError(t, os.WriteFile(bad, []byte("{"), 0o600))
	assert.ErrorContains(t, updateKeyringAlgorithm(bad, envelope.AES256GCM), "parse keyring")
}
