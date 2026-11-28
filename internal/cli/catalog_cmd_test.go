package cli

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/keylatch/keylatch/internal/crypto/envelope"
	"github.com/keylatch/keylatch/internal/exitcode"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const validCatalogLine = `{"app":"acmetool","name":"Acme Tool","category":"ai","hosts":["api.acme.example"],"inject":{"kind":"header","name":"Authorization","format":"Bearer {value}"},"key_url":"https://acme.example/keys","source":"https://acme.example/docs","verified":true}`

func writeCatalogFile(t *testing.T, dir, name string, lines ...string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	data := ""
	for _, l := range lines {
		data += l + "\n"
	}
	require.NoError(t, os.WriteFile(p, []byte(data), 0o600))
	return p
}

func TestCatalogValidateChecksTheEmbeddedEntries(t *testing.T) {
	caNewVault(t, envelope.XChaCha20Poly1305)
	out, errOut, err := caRun(t, nil, "catalog", "validate")
	require.NoError(t, err, errOut)
	assert.Contains(t, out, "entries valid")
	assert.Empty(t, errOut)
}

func TestCatalogValidateAcceptsFilesAndDirectories(t *testing.T) {
	caNewVault(t, envelope.XChaCha20Poly1305)
	dir := t.TempDir()
	file := writeCatalogFile(t, dir, "ai.jsonl", validCatalogLine)

	out, errOut, err := caRun(t, nil, "catalog", "validate", file)
	require.NoError(t, err, errOut)
	assert.Contains(t, out, "1 entries valid")

	out, errOut, err = caRun(t, nil, "catalog", "validate", dir)
	require.NoError(t, err, errOut)
	assert.Contains(t, out, "1 entries valid")
}

func TestCatalogValidateReportsEveryProblemWithFileAndLine(t *testing.T) {
	caNewVault(t, envelope.XChaCha20Poly1305)
	dir := t.TempDir()
	wildcard := `{"app":"wild","name":"Wild","category":"ai","hosts":["*.acme.example"],"inject":{"kind":"header","name":"Authorization","format":"Bearer {value}"},"key_url":"https://acme.example/keys","source":"https://acme.example/docs","verified":true}`
	clash := `{"app":"openrouter","name":"Clash","category":"ai","hosts":["api.clash.example"],"inject":{"kind":"header","name":"Authorization","format":"Bearer {value}"},"key_url":"https://clash.example/keys","source":"https://clash.example/docs","verified":true}`
	file := writeCatalogFile(t, dir, "ai.jsonl", validCatalogLine, wildcard, `{"app":`, clash)

	out, errOut, err := caRun(t, nil, "catalog", "validate", file)
	require.Error(t, err)
	assert.Equal(t, exitcode.UserError, caExitCode(err))
	assert.Empty(t, out)
	assert.NotContains(t, errOut, file+":1:")
	for _, want := range []string{
		file + ":2:", "wildcards are not supported",
		file + ":3:",
		file + ":4:", `id "openrouter" is already a provider template id`,
	} {
		assert.Contains(t, errOut, want)
	}
}

func TestCatalogValidateReportsUnreadablePaths(t *testing.T) {
	caNewVault(t, envelope.XChaCha20Poly1305)
	dir := t.TempDir()
	missing := filepath.Join(dir, "missing.jsonl")

	_, errOut, err := caRun(t, nil, "catalog", "validate", missing)
	require.Error(t, err)
	assert.Contains(t, errOut, missing)

	empty := t.TempDir()
	_, errOut, err = caRun(t, nil, "catalog", "validate", empty)
	require.Error(t, err)
	assert.Contains(t, errOut, "no .jsonl files")

	wrongExt := writeCatalogFile(t, dir, "ai.json", validCatalogLine)
	_, errOut, err = caRun(t, nil, "catalog", "validate", wrongExt)
	require.Error(t, err)
	assert.Contains(t, errOut, "entry files end in .jsonl")
}
