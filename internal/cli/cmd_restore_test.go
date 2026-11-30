package cli

import (
	"archive/tar"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/keylatch/keylatch/internal/backend"
	"github.com/keylatch/keylatch/internal/brokerapi"
	"github.com/keylatch/keylatch/internal/configbackup"
	"github.com/keylatch/keylatch/internal/crypto/envelope"
	"github.com/keylatch/keylatch/internal/exitcode"
	"github.com/keylatch/keylatch/internal/llmcontext"
	"github.com/keylatch/keylatch/internal/policy/connpolicy"
	"github.com/keylatch/keylatch/internal/presence/presencetest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// cbTree returns every file under dir with its content.
func cbTree(t *testing.T, dir string) map[string]string {
	t.Helper()
	out := map[string]string{}
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		b, err := os.ReadFile(p)
		rel, _ := filepath.Rel(dir, p)
		out[filepath.ToSlash(rel)] = string(b)
		return err
	})
	if !errors.Is(err, fs.ErrNotExist) {
		require.NoError(t, err)
	}
	return out
}

// cbBackup writes a backup of the fixture's configuration and returns its path.
func cbBackup(t *testing.T) string {
	t.Helper()
	archive := filepath.Join(t.TempDir(), "config.tar")
	_, errOut, err := caRun(t, nil, "config", "backup", "--output", archive)
	require.NoError(t, err, errOut)
	return archive
}

// cbAllowlisted collects the fixture's configuration the way backup does.
func cbAllowlisted(t *testing.T) []configbackup.File {
	t.Helper()
	files, err := configbackup.Collect(configbackup.LayoutFor(llmcontext.DefaultLookup))
	require.NoError(t, err)
	return files
}

// cbWipeConfig removes every allowlisted file, keeping the bootstrap keyring,
// the vault and everything else.
func cbWipeConfig(t *testing.T, f *caFixture) {
	t.Helper()
	for _, p := range configbackup.LayoutFor(llmcontext.DefaultLookup).Paths {
		require.NoError(t, os.RemoveAll(p))
	}
	_, err := os.Stat(f.krPath)
	require.NoError(t, err, "the wipe keeps the bootstrap keyring")
}

func cbAssertSameConfig(t *testing.T, want, got []configbackup.File) {
	t.Helper()
	require.Len(t, got, len(want))
	g := map[string][]byte{}
	for _, f := range got {
		g[f.Name] = f.Data
	}
	for _, f := range want {
		if bytes.Equal(f.Data, g[f.Name]) {
			continue
		}
		// The policy store re-marshals documents; compare them as JSON.
		var a, b any
		require.NoError(t, json.Unmarshal(f.Data, &a), f.Name)
		require.NoError(t, json.Unmarshal(g[f.Name], &b), f.Name)
		assert.Equal(t, a, b, f.Name)
	}
}

// TestBackupRestoreRoundTripWithCanaries seeds the vault, a backend login
// credential and a sealed session with canary values, backs up, wipes the
// configuration, restores, and checks the configuration is the same and no
// canary is in the archive.
func TestBackupRestoreRoundTripWithCanaries(t *testing.T) {
	f := caNewVault(t, envelope.XChaCha20Poly1305)
	cbSeedConfig(t, f)
	ctx := context.Background()
	store := newDispatchedStore(f.cfg, f.env)
	canaries := []string{caSecret("vault-openrouter"), caSecret("vault-anthropic"), caSecret("login"), caSecret("session")}
	require.NoError(t, store.Set(ctx, "default/ai/openrouter/api_key", []byte(canaries[0]), backend.Meta{}))
	require.NoError(t, store.Set(ctx, "default/ai/anthropic/token", []byte(canaries[1]), backend.Meta{}))
	cbWrite(t, filepath.Join(f.configDir, "backend-credentials", "vault-login.enc"), canaries[2])
	cbWrite(t, filepath.Join(f.configDir, "sessions", "bw.session.enc"), canaries[3])

	original := cbAllowlisted(t)
	archive := cbBackup(t)
	raw, err := os.ReadFile(archive)
	require.NoError(t, err)
	for _, c := range canaries {
		assert.False(t, bytes.Contains(raw, []byte(c)), "the archive holds a canary value")
	}
	assert.False(t, bytes.Contains(raw, []byte("vault-login")), "the archive holds a credential reference")

	cbWipeConfig(t, f)
	presencetest.Approve(t)
	out, errOut, err := caRun(t, nil, "config", "restore", archive)
	require.NoError(t, err, errOut)
	assert.Contains(t, out, "restore: ")
	for _, c := range canaries {
		assert.NotContains(t, out+errOut, c)
	}
	restored := cbAllowlisted(t)
	cbAssertSameConfig(t, original, restored)

	// The secret values are still where they were: in the vault.
	v, _, err := store.Get(ctx, "default/ai/openrouter/api_key")
	require.NoError(t, err)
	assert.Equal(t, canaries[0], string(v))

	// A second restore finds nothing to do.
	out, _, err = caRun(t, nil, "config", "restore", archive)
	require.NoError(t, err)
	assert.Contains(t, out, "already matches")
}

func TestRestoreKeepsThisMachinesCredentialReference(t *testing.T) {
	f := caNewVault(t, envelope.XChaCha20Poly1305)
	cbSeedConfig(t, f)
	archive := cbBackup(t)
	presencetest.Approve(t)
	_, errOut, err := caRun(t, nil, "config", "restore", archive)
	require.NoError(t, err, errOut)
	cfg, err := os.ReadFile(filepath.Join(f.configDir, "config.json"))
	require.NoError(t, err)
	assert.Contains(t, string(cfg), `"vault-login"`)
}

func TestRestoreBlockedInLLMSession(t *testing.T) {
	f := caNewVault(t, envelope.XChaCha20Poly1305)
	cbSeedConfig(t, f)
	archive := cbBackup(t)
	cbWipeConfig(t, f)
	before := cbTree(t, f.root)
	caSetLLMSession(t)
	presencetest.Approve(t)
	_, _, err := caRun(t, nil, "config", "restore", archive)
	require.Error(t, err)
	assert.Equal(t, exitcode.SecurityBlock, caExitCode(err))
	assert.Contains(t, err.Error(), "blocked in LLM sessions")
	assert.Equal(t, before, cbTree(t, f.root))
}

func TestRestoreWithoutPresenceIsRefused(t *testing.T) {
	for name, deny := range map[string]func(testing.TB){"no terminal": presencetest.NoTerminal, "declined": presencetest.Decline} {
		t.Run(name, func(t *testing.T) {
			f := caNewVault(t, envelope.XChaCha20Poly1305)
			cbSeedConfig(t, f)
			archive := cbBackup(t)
			cbWipeConfig(t, f)
			before := cbTree(t, f.root)
			deny(t)
			_, _, err := caRun(t, nil, "config", "restore", archive)
			require.Error(t, err)
			assert.Equal(t, exitcode.SecurityBlock, caExitCode(err))
			assert.Contains(t, err.Error(), "config.restore")
			// Only the audit log may record the refusal.
			after := cbTree(t, f.root)
			delete(after, "config/audit.log")
			delete(before, "config/audit.log")
			delete(after, "config/audit-salt")
			delete(before, "config/audit-salt")
			assert.Equal(t, before, after)
		})
	}
}

func TestRestorePresenceSummaryNamesTheChanges(t *testing.T) {
	f := caNewVault(t, envelope.XChaCha20Poly1305)
	cbSeedConfig(t, f)
	archive := cbBackup(t)
	cbWrite(t, filepath.Join(f.configDir, "actors.json"), `{"actors": []}`+"\n")
	seen := presencetest.Record(t)
	_, errOut, err := caRun(t, nil, "config", "restore", archive)
	require.NoError(t, err, errOut)
	require.Len(t, *seen, 1)
	assert.Contains(t, (*seen)[0], "config.restore: Restore keylatch configuration from "+archive)
	assert.Contains(t, (*seen)[0], "update actors.json")
}

func TestRestoreDryRunWritesNothing(t *testing.T) {
	f := caNewVault(t, envelope.XChaCha20Poly1305)
	cbSeedConfig(t, f)
	archive := cbBackup(t)
	cbWrite(t, filepath.Join(f.configDir, "actors.json"), `{"actors": [{"name": "other"}]}`+"\n")
	before := cbTree(t, f.root)
	presencetest.NoTerminal(t) // a dry run needs no presence
	out, errOut, err := caRun(t, nil, "config", "restore", "--dry-run", archive)
	require.NoError(t, err, errOut)
	assert.Contains(t, out, "update actors.json")
	assert.Contains(t, out, `- {"actors": [{"name": "other"}]}`)
	assert.Contains(t, out, "dry run, nothing was written")
	assert.Equal(t, before, cbTree(t, f.root))

	out, _, err = caRun(t, nil, "config", "restore", "--dry-run", "--json", archive)
	require.NoError(t, err)
	var res restoreResult
	require.NoError(t, json.Unmarshal([]byte(out), &res))
	assert.True(t, res.DryRun)
	assert.False(t, res.Applied)
	assert.Equal(t, 1, res.Counts[configbackup.ChangeUpdate], "%+v", res.Changes)
}

func TestRestoreJSONAfterApply(t *testing.T) {
	f := caNewVault(t, envelope.XChaCha20Poly1305)
	cbSeedConfig(t, f)
	archive := cbBackup(t)
	cbWipeConfig(t, f)
	presencetest.Approve(t)
	out, errOut, err := caRun(t, nil, "config", "restore", "--json", archive)
	require.NoError(t, err, errOut)
	var res restoreResult
	require.NoError(t, json.Unmarshal([]byte(out), &res))
	assert.True(t, res.Applied)
	assert.Positive(t, res.Counts[configbackup.ChangeAdd])
}

// cbLegacyArchive writes an archive in the shape of the old value export.
func cbLegacyArchive(t *testing.T) string {
	t.Helper()
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for name, data := range map[string]string{
		"keylatch-backup/header.json":                   `{"version":1,"argon2id":{"salt":"AAAA","time":3}}`,
		"keylatch-backup/default_ai_openrouter_api_key": "sealed-bytes",
	} {
		require.NoError(t, tw.WriteHeader(&tar.Header{Name: name, Size: int64(len(data)), Mode: 0o600}))
		_, err := tw.Write([]byte(data))
		require.NoError(t, err)
	}
	require.NoError(t, tw.Close())
	p := filepath.Join(t.TempDir(), "keylatch-backup-old.enc")
	require.NoError(t, os.WriteFile(p, buf.Bytes(), 0o600))
	return p
}

func TestRestoreRefusesOldValueArchive(t *testing.T) {
	f := caNewVault(t, envelope.XChaCha20Poly1305)
	cbSeedConfig(t, f)
	before := cbTree(t, f.root)
	presencetest.Approve(t)
	old := cbLegacyArchive(t)
	_, _, err := caRun(t, nil, "config", "restore", old)
	require.Error(t, err)
	var cliErr *CLIError
	require.True(t, errors.As(err, &cliErr))
	assert.Equal(t, exitcode.UserError, cliErr.Code)
	want := strings.ReplaceAll(valueArchiveMessage, "%s", old)
	assert.Equal(t, want, cliErr.Message)
	assert.Contains(t, cliErr.Message, "docs/backup.md")
	assert.Contains(t, cliErr.Message, "its own export")
	assert.Equal(t, before, cbTree(t, f.root))
}

// cbTamper rewrites one entry of an archive; edit returns the new name and
// content, or keep=false to drop the entry.
func cbTamper(t *testing.T, src string, edit func(name string, data []byte) (string, []byte)) string {
	t.Helper()
	in, err := os.Open(src)
	require.NoError(t, err)
	defer in.Close()
	var buf bytes.Buffer
	tr := tar.NewReader(in)
	tw := tar.NewWriter(&buf)
	for {
		h, err := tr.Next()
		if err != nil {
			break
		}
		var data bytes.Buffer
		_, err = data.ReadFrom(tr)
		require.NoError(t, err)
		name, content := edit(h.Name, data.Bytes())
		require.NoError(t, tw.WriteHeader(&tar.Header{Name: name, Size: int64(len(content)), Mode: 0o600, Typeflag: tar.TypeReg}))
		_, err = tw.Write(content)
		require.NoError(t, err)
	}
	require.NoError(t, tw.Close())
	p := filepath.Join(t.TempDir(), "tampered.tar")
	require.NoError(t, os.WriteFile(p, buf.Bytes(), 0o600))
	return p
}

func TestRestoreRefusesBadArchivesAndWritesNothing(t *testing.T) {
	cases := map[string]struct {
		edit func(name string, data []byte) (string, []byte)
		msg  string
	}{
		"hash mismatch": {func(n string, d []byte) (string, []byte) {
			if n == "actors.json" {
				return n, []byte(`{"actors": [{"name": "intruder"}]}` + "\n")
			}
			return n, d
		}, "SHA-256"},
		"unknown version": {func(n string, d []byte) (string, []byte) {
			if n == configbackup.ManifestName {
				return n, bytes.Replace(d, []byte(`"format_version": 1`), []byte(`"format_version": 9`), 1)
			}
			return n, d
		}, "format version 9"},
		"traversal entry": {func(n string, d []byte) (string, []byte) {
			if n == "actors.json" {
				return "../actors.json", d
			}
			return n, d
		}, "clean relative path"},
		"file outside the allowlist": {func(n string, d []byte) (string, []byte) {
			if n == "actors.json" {
				return "keyring/keyring.json", d
			}
			return n, d
		}, "may hold"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			f := caNewVault(t, envelope.XChaCha20Poly1305)
			cbSeedConfig(t, f)
			archive := cbTamper(t, cbBackup(t), tc.edit)
			cbWipeConfig(t, f)
			before := cbTree(t, f.root)
			presencetest.Approve(t)
			_, _, err := caRun(t, nil, "config", "restore", archive)
			require.Error(t, err)
			assert.Contains(t, err.Error(), tc.msg)
			assert.Contains(t, err.Error(), "Nothing was written")
			assert.Equal(t, before, cbTree(t, f.root))

			_, _, err = caRun(t, nil, "config", "restore", "--dry-run", archive)
			require.Error(t, err)
		})
	}
}

// cbBrokerPolicy is a broker whose policy holds one document, named after
// the connection, and a rules file.
func cbBrokerPolicy(t *testing.T, conn string) *fakeBroker {
	t.Helper()
	body, err := connpolicy.Marshal(connpolicy.Document{SchemaVersion: connpolicy.SchemaVersion, Connection: conn, Default: "deny"})
	require.NoError(t, err)
	files := map[string][]byte{
		"policy.json":                           []byte(`{"default_deny":true}`),
		"policy.d/" + connpolicy.FileName(conn): body,
	}
	f := &fakeBroker{handler: func(r brokerapi.Request) brokerapi.Response {
		if r.Op == brokerapi.OpPolicyExport {
			return brokerapi.Response{OK: true, Bundle: &brokerapi.Bundle{Files: files}}
		}
		return brokerapi.Response{}
	}}
	useFakeBroker(t, f)
	return f
}

func TestBackupWithBrokerHoldsTheBrokersPolicy(t *testing.T) {
	f := caNewVault(t, envelope.XChaCha20Poly1305)
	cbSeedConfig(t, f)
	cbBrokerPolicy(t, "brokered-conn")
	archive := cbBackup(t)
	a, err := configbackup.ReadFile(archive)
	require.NoError(t, err)
	var names []string
	for _, file := range a.Files {
		if configbackup.PolicyEntry(file.Name) {
			names = append(names, file.Name)
		}
	}
	assert.ElementsMatch(t, []string{"policy.d/" + connpolicy.FileName("brokered-conn"), "policy.json"}, names)
}

func TestRestoreWithBrokerSendsThePolicyToTheBroker(t *testing.T) {
	f := caNewVault(t, envelope.XChaCha20Poly1305)
	cbSeedConfig(t, f)
	archive := cbBackup(t)
	localPolicy := cbTree(t, filepath.Join(f.configDir, "policy.d"))
	require.NotEmpty(t, localPolicy)

	b := cbBrokerPolicy(t, "brokered-conn")
	presencetest.Approve(t)
	out, errOut, err := caRun(t, nil, "config", "restore", "--dry-run", archive)
	require.NoError(t, err, errOut)
	assert.Contains(t, out, "policy.d/"+connpolicy.FileName("brokered-conn"))
	for _, c := range b.calls {
		assert.NotEqual(t, brokerapi.OpPolicyAccept, c.Op, "a dry run must not change the broker's policy")
	}

	out, errOut, err = caRun(t, nil, "config", "restore", archive)
	require.NoError(t, err, errOut)
	assert.Contains(t, out, "the broker accepted the policy")
	accept := b.calls[len(b.calls)-1]
	require.Equal(t, brokerapi.OpPolicyAccept, accept.Op)
	assert.NotEmpty(t, accept.Proof)
	assert.NotEmpty(t, accept.Base)
	assert.Contains(t, accept.Files, "policy.json")
	assert.NotContains(t, accept.Files, "policy.d/"+connpolicy.FileName("brokered-conn"), "documents the backup lacks are replaced")
	assert.Greater(t, len(accept.Files), 1)
	assert.Equal(t, localPolicy, cbTree(t, filepath.Join(f.configDir, "policy.d")), "this user's policy directory is not the broker's policy")
}

func TestRestoreNeedsOneArchive(t *testing.T) {
	caNewVault(t, envelope.XChaCha20Poly1305)
	_, _, err := caRun(t, nil, "config", "restore")
	require.Error(t, err)
	_, _, err = caRun(t, nil, "config", "restore", filepath.Join(t.TempDir(), "missing.tar"))
	require.Error(t, err)
	assert.Contains(t, err.Error(), "Nothing was written")
}
