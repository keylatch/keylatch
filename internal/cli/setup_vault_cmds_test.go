package cli

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/keylatch/keylatch/internal/backend/credref"
	"github.com/keylatch/keylatch/internal/config"
	"github.com/keylatch/keylatch/internal/crypto/keyring"
	"github.com/keylatch/keylatch/internal/exitcode"
	"github.com/keylatch/keylatch/internal/llmcontext"
	"github.com/keylatch/keylatch/internal/paths"
	"github.com/keylatch/keylatch/internal/testutil"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// bootstrapEnv isolates a keylatch install whose vault identity is supplied
// through KEYLATCH_AGE_IDENTITY, so no OS keyring is consulted, and opts in to
// the file backend.
func bootstrapEnv(t *testing.T) *caFixture {
	t.Helper()
	f := caNewEnv(t)
	caWriteIdentity(t, f.identity)
	t.Setenv("KEYLATCH_ALLOW_UNSUPPORTED_BACKEND", "file")
	t.Setenv("KEYLATCH_KEYRING_PATH", "")
	t.Setenv("KEYLATCH_KEYRING_DIR", "")
	prev := insecureFileKEKAllowed
	insecureFileKEKAllowed = func() bool { return false }
	t.Cleanup(func() { insecureFileKEKAllowed = prev })
	return f
}

func TestSetupVaultListsTheBackendsWithTheirTier(t *testing.T) {
	cdIsolate(t)
	out, _, err := caRun(t, nil, "setup", "vault")
	require.NoError(t, err)
	header := strings.Fields(strings.SplitN(out, "\n", 2)[0])
	assert.Equal(t, []string{"ID", "TIER", "NOTE"}, header)
	assert.Contains(t, out, "bw")
	assert.Contains(t, out, "op")

	out, _, err = caRun(t, nil, "setup", "vault", "--json")
	require.NoError(t, err)
	var rows []backendListEntry
	require.NoError(t, json.Unmarshal([]byte(out), &rows), out)
	require.NotEmpty(t, rows)
	ids := map[string]string{}
	for _, r := range rows {
		assert.NotEmpty(t, r.Tier)
		ids[r.ID] = r.Tier
	}
	assert.Contains(t, ids, "bw")
	assert.Contains(t, ids, "op")
}

func TestSetupVaultFileDryRunWritesNothing(t *testing.T) {
	f := bootstrapEnv(t)

	out, _, err := caRun(t, nil, "setup", "vault", "file", "--dry-run")
	require.NoError(t, err)
	assert.Contains(t, out, f.configDir)
	_, statErr := os.Stat(paths.ResolveKeyringPath(llmcontext.DefaultLookup))
	assert.True(t, os.IsNotExist(statErr), "a dry run must not create the keyring")
	_, statErr = os.Stat(filepath.Join(f.configDir, "config.json"))
	assert.True(t, os.IsNotExist(statErr), "a dry run must not create the config")

	out, _, err = caRun(t, nil, "setup", "vault", "file", "--dry-run", "--json")
	require.NoError(t, err)
	plan, err := ParseBootstrapPlan([]byte(out))
	require.NoError(t, err, out)
	require.NotEmpty(t, plan.Steps)
	for _, s := range plan.Steps {
		assert.False(t, s.Done && s.Action != "noop", "dry run step %s must not be done", s.Path)
	}
}

func TestSetupVaultFileCreatesTheKeyringAndIsIdempotent(t *testing.T) {
	f := bootstrapEnv(t)

	out, _, err := caRun(t, nil, "setup", "vault", "file")
	require.NoError(t, err)
	assert.Contains(t, out, "config.json")
	first, err := keyring.ReadHeader(paths.ResolveKeyringPath(llmcontext.DefaultLookup))
	require.NoError(t, err)
	assert.NotEmpty(t, first.Salt)
	cfg, err := os.ReadFile(filepath.Join(f.configDir, "config.json"))
	require.NoError(t, err)
	assert.Contains(t, string(cfg), `"file"`)

	_, _, err = caRun(t, nil, "setup", "vault", "file")
	require.NoError(t, err)
	second, err := keyring.ReadHeader(paths.ResolveKeyringPath(llmcontext.DefaultLookup))
	require.NoError(t, err)
	assert.Equal(t, first.Salt, second.Salt, "running it again keeps the keyring")
}

func TestSetupVaultFileForceAsksBeforeDestroyingTheKeyring(t *testing.T) {
	bootstrapEnv(t)
	_, _, err := caRun(t, nil, "setup", "vault", "file")
	require.NoError(t, err)
	krPath := paths.ResolveKeyringPath(llmcontext.DefaultLookup)
	before, err := keyring.ReadHeader(krPath)
	require.NoError(t, err)

	out, _, err := caRun(t, strings.NewReader("n\n"), "setup", "vault", "file", "--force")
	require.NoError(t, err)
	assert.Contains(t, out, "Destroy existing keyring and re-initialize? [y/N]:")
	assert.Contains(t, out, "Aborted.")
	after, err := keyring.ReadHeader(krPath)
	require.NoError(t, err)
	assert.Equal(t, before.Salt, after.Salt, "declining must keep the keyring")

	out, _, err = caRun(t, strings.NewReader("yes\n"), "setup", "vault", "file", "--force")
	require.NoError(t, err)
	assert.NotContains(t, out, "Aborted.")
	after, err = keyring.ReadHeader(krPath)
	require.NoError(t, err)
	assert.NotEqual(t, before.Salt, after.Salt, "confirming must create a new keyring")
}

func TestSetupVaultRejectsAServiceForAVaultThatTakesNone(t *testing.T) {
	bootstrapEnv(t)
	_, _, err := caRun(t, nil, "setup", "vault", "file", "svc")
	requireExitCode(t, err, exitcode.UserError)
	assert.Contains(t, err.Error(), "takes no service name")
}

func TestSetupVaultOnePasswordSigninUsesAServiceAccount(t *testing.T) {
	cdIsolate(t)
	t.Setenv("OP_SERVICE_ACCOUNT_TOKEN", "ops_fake_token_value")
	out, _, err := caRun(t, nil, "setup", "vault", "1password")
	require.NoError(t, err)
	assert.Contains(t, out, "OP_SERVICE_ACCOUNT_TOKEN is set")
	assert.NotContains(t, out, "ops_fake_token_value")
}

func TestSetupVaultOnePasswordStoresACredentialThroughTheOpCLI(t *testing.T) {
	cdIsolate(t)
	bin, dir := cdFakeVendor(t, "op")
	t.Setenv("KEYLATCH_OP_BIN", bin)
	cdRespond(t, dir, "item-get", "", "\"svc\" isn't an item in vault Keylatch", 1)
	cdRespond(t, dir, "item-create", `{"id":"new1"}`, "", 0)
	secret := cdFakeSecret()
	cdRespondAfterWrite(t, dir, "item-get", `{"id":"new1","title":"svc","fields":[{"label":"api_key","value":"`+secret+`"}]}`)

	out, errOut, err := caRun(t, strings.NewReader(secret+"\n"), "setup", "vault", "op", "svc", "--from-stdin")
	require.NoError(t, err, errOut)
	assert.Contains(t, out, "Pushed svc to 1Password vault")
	assert.NotContains(t, out+errOut, secret)
	var created bool
	for _, c := range cdCalls(t, dir) {
		created = created || strings.HasPrefix(c, "item create")
		assert.NotContains(t, c, secret, "the value must never be an argument")
	}
	assert.True(t, created)
}

func TestSetupVaultKeychainGoesThroughBootstrap(t *testing.T) {
	dir := cdIsolate(t)

	withOSKeychain(t, errors.New("no D-Bus session bus in this session"))
	_, _, err := caRun(t, nil, "setup", "vault", "keychain")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "no D-Bus session bus in this session")
	assert.NoFileExists(t, filepath.Join(dir, "config.json"))

	withOSKeychain(t, nil)
	_, errOut, err := caRun(t, nil, "setup", "vault", "keychain")
	require.NoError(t, err, errOut)
	cfg, err := config.Load(filepath.Join(dir, "config.json"))
	require.NoError(t, err)
	assert.Equal(t, "keychain", cfg.Backend)
}

func TestSetupVaultRemoteLoginStoresTheCredentialWrapped(t *testing.T) {
	testutil.SetupHermeticConfig(t)
	testutil.SetupTestKeyring(t)
	testutil.ClearLLMSessionEnv(t)
	withInteractiveStdin(t, true)
	withHiddenAnswers(t, "s.vault-token-value", "", "")

	out, errOut, err := caRun(t, nil, "setup", "vault", "vault", "--ref", "prod-vault")
	require.NoError(t, err, errOut)
	assert.Contains(t, out, `credential stored as "prod-vault"`)
	assert.NotContains(t, out+errOut, "s.vault-token-value")
	raw, err := os.ReadFile(credref.Path(llmcontext.DefaultLookup, "prod-vault"))
	require.NoError(t, err)
	assert.NotContains(t, string(raw), "s.vault-token-value", "the credential must not be stored in the clear")
}

func TestSetupVaultOnePasswordWithARefIsALoginNotAServiceCredential(t *testing.T) {
	testutil.SetupHermeticConfig(t)
	testutil.ClearLLMSessionEnv(t)
	withInteractiveStdin(t, true)

	_, _, err := caRun(t, nil, "setup", "vault", "op", "--ref", "team-op")
	require.Error(t, err)
	assert.Equal(t, exitcode.UserError, codedOf(err))
	assert.Contains(t, err.Error(), "backend login:")
}

func TestSetupVaultBitwardenStoresAServiceCredential(t *testing.T) {
	cdIsolate(t)
	bin, dir := cdFakeVendor(t, "bw")
	t.Setenv("KEYLATCH_BW_BIN", bin)
	t.Setenv("BW_SESSION", "cd-session-"+strings.Repeat("s", 10))
	cdRespond(t, dir, "get-item", "", "Not found.", 1)
	secret := cdFakeSecret()

	out, errOut, err := caRun(t, strings.NewReader(secret+"\n"), "setup", "vault", "bitwarden", "svc", "--from-stdin", "--field", "token")
	require.NoError(t, err, errOut)
	assert.Contains(t, out, "Pushed svc to Bitwarden")
	assert.NotContains(t, out+errOut, secret)
	calls := cdCalls(t, dir)
	require.GreaterOrEqual(t, len(calls), 2)
	assert.Equal(t, "create item", calls[1])
}

func TestSetupVaultMoveReportsAPlanFileThatCannotBeCreated(t *testing.T) {
	f := newMigrateFixture(t)
	missing := filepath.Join(t.TempDir(), "missing")
	t.Setenv("TMPDIR", missing)
	t.Setenv("TMP", missing)
	t.Setenv("TEMP", missing)

	_, err := runMigrateCLI(t, "", "--to", "bw", "--map", f.mapFile)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "create the plan file")
	assert.Zero(t, f.store.puts)
}
