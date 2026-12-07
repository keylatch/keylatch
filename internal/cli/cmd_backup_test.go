package cli

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/keylatch/keylatch/internal/audit"
	"github.com/keylatch/keylatch/internal/configbackup"
	"github.com/keylatch/keylatch/internal/crypto/envelope"
	"github.com/keylatch/keylatch/internal/exitcode"
	"github.com/keylatch/keylatch/internal/policy/connpolicy"
	"github.com/keylatch/keylatch/internal/presence/presencetest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// cbWrite writes a 0600 file, creating its directory.
func cbWrite(t *testing.T, p, content string) {
	t.Helper()
	require.NoError(t, os.MkdirAll(filepath.Dir(p), 0o700))
	require.NoError(t, os.WriteFile(p, []byte(content), 0o600))
}

// cbSeedConfig writes a small configuration into the fixture: settings with
// a backend login reference, an actor, a custom secret registration and a
// gateway config.
func cbSeedConfig(t *testing.T, f *caFixture) {
	t.Helper()
	cbWrite(t, filepath.Join(f.configDir, "config.json"), `{
  "version": 1,
  "backend": "file",
  "data_dir": "`+filepath.ToSlash(f.vaultDir)+`",
  "default_namespace": "default",
  "backends": {"vault": {"credential_ref": "vault-login"}},
  "connections": {"github": {"mint": {"github_app": {"callers": ["agent"], "max_ttl": "10m"}}}}
}
`)
	cbWrite(t, filepath.Join(f.configDir, "actors.json"), `{"actors": [{"name": "ci-bot"}]}`+"\n")
	cbWrite(t, filepath.Join(f.configDir, "custom-secrets.json"), `{"secrets": [{"name": "acme", "hosts": ["api.acme.test"], "paths": ["/"], "injection": {"kind": "header", "name": "X-Key", "format": "{value}"}, "created_at": "2026-01-01T00:00:00Z"}]}`+"\n")
	cbWrite(t, filepath.Join(f.root, "gateway", "config.json"), `{"version": 1, "bind": "127.0.0.1:7878", "mode": "local"}`+"\n")
	docs, err := exampleDocuments()
	require.NoError(t, err)
	require.NotEmpty(t, docs)
	require.NoError(t, connpolicy.Store{Dir: filepath.Join(f.configDir, "policy.d")}.Replace(docs))
}

func TestBackupCmdBlockedInLLMSession(t *testing.T) {
	caNewVault(t, envelope.XChaCha20Poly1305)
	caSetLLMSession(t)
	archive := filepath.Join(t.TempDir(), "out.tar")
	_, _, err := caRun(t, nil, "config", "backup", "--output", archive)
	var cliErr *CLIError
	require.True(t, errors.As(err, &cliErr), "err = %v", err)
	assert.Equal(t, exitcode.SecurityBlock, cliErr.Code)
	assert.Contains(t, cliErr.Message, "blocked in LLM sessions")
	assert.Contains(t, cliErr.Message, "detected via: ")
	assert.Equal(t, exitcode.SecurityBlock, caExitCode(err))
	_, statErr := os.Stat(archive)
	assert.True(t, os.IsNotExist(statErr))
}

func TestBackupCmdNeedsNoPresenceOrPassphrase(t *testing.T) {
	f := caNewVault(t, envelope.XChaCha20Poly1305)
	cbSeedConfig(t, f)
	presencetest.NoTerminal(t)
	withInteractiveStdin(t, false)
	archive := filepath.Join(t.TempDir(), "out.tar")
	out, errOut, err := caRun(t, nil, "config", "backup", "--output", archive)
	require.NoError(t, err, errOut)
	assert.Contains(t, out, "backed up ")
	assert.Contains(t, out, "(no secret values)")
	info, err := os.Stat(archive)
	require.NoError(t, err)
	if os.PathSeparator == '/' {
		assert.Equal(t, os.FileMode(0o600), info.Mode().Perm())
	}
}

func TestBackupCmdJSONListsFilesAndCounts(t *testing.T) {
	f := caNewVault(t, envelope.XChaCha20Poly1305)
	cbSeedConfig(t, f)
	archive := filepath.Join(t.TempDir(), "out.tar")
	out, errOut, err := caRun(t, nil, "config", "backup", "--output", archive, "--json")
	require.NoError(t, err, errOut)
	var res backupResult
	require.NoError(t, json.Unmarshal([]byte(out), &res))
	assert.Equal(t, archive, res.Output)
	var names []string
	for _, fl := range res.Files {
		names = append(names, fl.Name)
		assert.Positive(t, fl.Size)
	}
	assert.Contains(t, names, "config.json")
	assert.Contains(t, names, "actors.json")
	assert.Contains(t, names, "custom-secrets.json")
	assert.Contains(t, names, "gateway/config.json")
	assert.Equal(t, len(res.Files), res.Counts["files"])
	docs, err := exampleDocuments()
	require.NoError(t, err)
	assert.Equal(t, len(docs), res.Counts["policy.d"])
}

func TestBackupCmdDefaultOutputName(t *testing.T) {
	caNewVault(t, envelope.XChaCha20Poly1305)
	work := t.TempDir()
	t.Chdir(work)
	prev := backupNow
	backupNow = func() time.Time { return time.Date(2026, 11, 29, 10, 0, 0, 0, time.UTC) }
	t.Cleanup(func() { backupNow = prev })

	out, errOut, err := caRun(t, nil, "config", "backup")
	require.NoError(t, err, errOut)
	assert.Contains(t, out, "backed up 0 configuration file(s) to keylatch-config-2026-11-29T10-00-00Z.tar")
	a, err := configbackup.ReadFile(filepath.Join(work, "keylatch-config-2026-11-29T10-00-00Z.tar"))
	require.NoError(t, err)
	assert.Empty(t, a.Files)

	// A second backup in the same second never overwrites the first.
	_, _, err = caRun(t, nil, "config", "backup")
	var cliErr *CLIError
	require.True(t, errors.As(err, &cliErr), "err = %v", err)
	assert.Contains(t, cliErr.Message, "already exists")
}

func TestBackupCmdRefusesWhenTheScanFindsASecret(t *testing.T) {
	f := caNewVault(t, envelope.XChaCha20Poly1305)
	cbSeedConfig(t, f)
	leaked := "ghp_" + strings.Repeat("Q", 32)
	cbWrite(t, filepath.Join(f.configDir, "actors.json"), `{"actors": [{"name": "bot", "note": "`+leaked+`"}]}`+"\n")
	archive := filepath.Join(t.TempDir(), "out.tar")
	out, errOut, err := caRun(t, nil, "config", "backup", "--output", archive)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "actors.json:1 (credential)")
	assert.NotContains(t, out+errOut+err.Error(), leaked)
	_, statErr := os.Stat(archive)
	assert.True(t, os.IsNotExist(statErr), "a refused backup writes no file")
}

func TestBackupCmdRefusesUnreadableConfig(t *testing.T) {
	f := caNewVault(t, envelope.XChaCha20Poly1305)
	cbWrite(t, filepath.Join(f.configDir, "custom-secrets.json"), "not json")
	archive := filepath.Join(t.TempDir(), "out.tar")
	_, _, err := caRun(t, nil, "config", "backup", "--output", archive)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "nothing was written")
	_, statErr := os.Stat(archive)
	assert.True(t, os.IsNotExist(statErr))
}

func TestBackupCmdUnwritableOutput(t *testing.T) {
	caNewVault(t, envelope.XChaCha20Poly1305)
	_, _, err := caRun(t, nil, "config", "backup", "--output", filepath.Join(t.TempDir(), "missing", "out.tar"))
	require.Error(t, err)
	assert.Contains(t, err.Error(), "backup:")
}

func TestBackupCmdPassphraseFlagsAreGone(t *testing.T) {
	caNewVault(t, envelope.XChaCha20Poly1305)
	_, _, err := caRun(t, nil, "config", "backup", "--passphrase-file", "/dev/null")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "unknown flag")
}

func TestBackupAndRestoreAreAudited(t *testing.T) {
	f := caNewVault(t, envelope.XChaCha20Poly1305)
	cbSeedConfig(t, f)
	events, _ := capturedAudit(t)
	archive := filepath.Join(t.TempDir(), "out.tar")
	_, errOut, err := caRun(t, nil, "config", "backup", "--output", archive)
	require.NoError(t, err, errOut)
	cbWrite(t, filepath.Join(f.configDir, "actors.json"), `{"actors": []}`+"\n")
	presencetest.Approve(t)
	_, errOut, err = caRun(t, nil, "config", "restore", archive)
	require.NoError(t, err, errOut)
	got := actions(events())
	assert.Contains(t, got, audit.ActionConfigBackup)
	assert.Contains(t, got, audit.ActionConfigRestore)
	for _, ev := range events() {
		if ev.Action == audit.ActionConfigRestore {
			assert.EqualValues(t, 1, ev.Extra["files"])
			assert.Equal(t, "0 added, 1 updated, 0 removed", ev.Extra["change"])
		}
	}
}
