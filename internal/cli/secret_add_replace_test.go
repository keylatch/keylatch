package cli

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/keylatch/keylatch/internal/crypto/envelope"
	"github.com/keylatch/keylatch/internal/customsecret"
	"github.com/keylatch/keylatch/internal/exitcode"
	"github.com/keylatch/keylatch/internal/llmcontext"
	"github.com/keylatch/keylatch/internal/paths"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func addAcme(t *testing.T, value string, extra ...string) (string, error) {
	t.Helper()
	out, _, err := caRun(t, caStdinFile(t, value), secretAddArgs(append([]string{"--value-stdin"}, extra...)...)...)
	return out, err
}

func TestSecretAddRefusesADuplicateAndReplaceNeedsAnExistingSecret(t *testing.T) {
	f := secretFixture(t)

	out, err := addAcme(t, secretTestValue)
	require.NoError(t, err)
	assert.Contains(t, out, "custom secret added: acme -> api.acme.example")
	assert.Contains(t, out, "gateway path: /sdk/acme/v1/<path>")
	assert.NotContains(t, out, secretTestValue)

	_, err = addAcme(t, "another-live-0123456789abcdef")
	requireExitCode(t, err, exitcode.UserError)
	assert.Contains(t, err.Error(), `custom secret "acme" already exists`)
	got, err := storedValue(t, f, "acme")
	require.NoError(t, err)
	assert.Equal(t, secretTestValue, string(got), "a refused add must not overwrite the value")

	_, _, err = caRun(t, caStdinFile(t, secretTestValue), "connection", "add", "unknown", "--custom", "--host", "api.acme.example",
		"--header", "Authorization: Bearer {value}", "--value-stdin", "--replace")
	requireExitCode(t, err, exitcode.UserError)
	assert.Contains(t, err.Error(), `custom secret "unknown" does not exist`)
}

func TestSecretAddReplaceChangesTheValueOrKeepsIt(t *testing.T) {
	f := secretFixture(t)
	_, err := addAcme(t, secretTestValue)
	require.NoError(t, err)

	const next = "acme-next-0123456789abcdef"
	out, err := addAcme(t, next, "--replace")
	require.NoError(t, err)
	assert.Contains(t, out, "custom secret replaced: acme -> api.acme.example")
	assert.Contains(t, out, "restart the gateway")
	got, err := storedValue(t, f, "acme")
	require.NoError(t, err)
	assert.Equal(t, next, string(got))

	// Without a value the stored one stays and the rules change.
	out, _, err = caRun(t, nil, "connection", "add", "acme", "--custom", "--host", "api2.acme.example",
		"--header", "X-Api-Key: {value}", "--replace")
	require.NoError(t, err)
	assert.Contains(t, out, "custom secret replaced: acme -> api2.acme.example")
	got, err = storedValue(t, f, "acme")
	require.NoError(t, err)
	assert.Equal(t, next, string(got), "replace without a value keeps the stored one")
	s, err := customsecret.Find(paths.CustomSecrets(llmcontext.DefaultLookup), "acme")
	require.NoError(t, err)
	assert.Equal(t, []string{"api2.acme.example"}, s.Hosts)
}

func TestSecretAddNeedsExactlyOneValueSource(t *testing.T) {
	secretFixture(t)
	_, _, err := caRun(t, nil, secretAddArgs()...)
	requireExitCode(t, err, exitcode.UserError)
	assert.Contains(t, err.Error(), "exactly one of --value-stdin or --ref")

	_, _, err = caRun(t, caStdinFile(t, secretTestValue), secretAddArgs("--value-stdin", "--ref", "op://Private/acme/key")...)
	requireExitCode(t, err, exitcode.UserError)
	assert.Contains(t, err.Error(), "exactly one of --value-stdin or --ref")
}

func TestSecretAddRefusesANameAProviderUses(t *testing.T) {
	f := secretFixture(t)
	_, _, err := caRun(t, caStdinFile(t, secretTestValue), "connection", "add", "github", "--custom", "--host", "api.acme.example",
		"--header", "Authorization: Bearer {value}", "--value-stdin")
	require.Error(t, err)
	assert.False(t, valueExists(t, f, customsecret.ValuePath("github")))
}

func TestSecretAddStopsOnAnUnreadableRulesFile(t *testing.T) {
	f := secretFixture(t)
	rules := paths.CustomSecrets(llmcontext.DefaultLookup)
	require.NoError(t, os.MkdirAll(filepath.Dir(rules), 0o700))
	require.NoError(t, os.WriteFile(rules, []byte("{not json"), 0o600))

	_, err := addAcme(t, secretTestValue)
	require.Error(t, err)
	assert.False(t, valueExists(t, f, customsecret.ValuePath("acme")), "nothing is written when the rules cannot be read")
}

func TestSecretAddRefusesWhenTheApproverPassphraseIsMissingOrWrong(t *testing.T) {
	f := caNewVault(t, envelope.XChaCha20Poly1305)
	withInteractiveStdin(t, true)
	_, _, err := caRun(t, caStdinFile(t, secretTestValue), secretAddArgs("--value-stdin")...)
	requireExitCode(t, err, exitcode.SecurityBlock)
	assert.Contains(t, err.Error(), "none is set")
	assert.False(t, valueExists(t, f, customsecret.ValuePath("acme")))
}

func TestSecretAddStopsWhenTheValueCannotBeStored(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("directory modes do not restrict this account")
	}
	f := secretFixture(t)
	require.NoError(t, os.Chmod(f.vaultDir, 0o500))
	t.Cleanup(func() { _ = os.Chmod(f.vaultDir, 0o700) })

	_, err := addAcme(t, secretTestValue)
	require.Error(t, err)
	assert.Equal(t, exitcode.OperationFailed, codedOf(err))
	assert.Contains(t, err.Error(), "store value")
	secrets, loadErr := customsecret.Load(paths.CustomSecrets(llmcontext.DefaultLookup))
	require.NoError(t, loadErr)
	assert.Empty(t, secrets, "no rule may be saved for a value that was not stored")
}

func TestSecretAddRefusesWhenTheAuditLogCannotBeOpened(t *testing.T) {
	f := secretFixture(t)
	blocker := filepath.Join(t.TempDir(), "blocker")
	require.NoError(t, os.WriteFile(blocker, []byte("x"), 0o600))
	t.Setenv("KEYLATCH_AUDIT_PATH", filepath.Join(blocker, "audit.log"))

	_, err := addAcme(t, secretTestValue)
	require.Error(t, err)
	assert.False(t, valueExists(t, f, customsecret.ValuePath("acme")), "an unaudited write would not be recorded, so none is made")
}
