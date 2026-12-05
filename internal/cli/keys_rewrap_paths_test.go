package cli

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/keylatch/keylatch/internal/backend/file"
	"github.com/keylatch/keylatch/internal/crypto/argon2"
	"github.com/keylatch/keylatch/internal/crypto/kek"
	"github.com/keylatch/keylatch/internal/exitcode"
	"github.com/keylatch/keylatch/internal/llmcontext"
	"github.com/keylatch/keylatch/internal/paths"
	"github.com/keylatch/keylatch/internal/presence/presencetest"
	"github.com/keylatch/keylatch/internal/testutil"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestRewrapNeedsAKeyring(t *testing.T) {
	presenceTestEnv(t)
	presencetest.Approve(t)
	_, err := runCLI(t, "config", "keys", "rotate", "--to", "keystore")
	requireExitCode(t, err, exitcode.UserError)
	assert.Contains(t, err.Error(), "no keyring at")
	assert.Contains(t, err.Error(), "keylatch setup")
}

func TestRewrapReportsAnUnreadableKeyring(t *testing.T) {
	plaintextInstall(t)
	require.NoError(t, os.WriteFile(paths.ResolveKeyringPath(llmcontext.DefaultLookup), []byte("{"), 0o600))
	_, err := runCLI(t, "config", "keys", "rotate", "--to", "keystore")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "keys:")
}

func TestRewrapToKeystoreTwiceChangesNothingTheSecondTime(t *testing.T) {
	f := plaintextInstall(t)
	_, err := runCLI(t, "config", "keys", "rotate", "--to", "keystore")
	require.NoError(t, err)
	before := f.header(t)

	out, err := runCLI(t, "config", "keys", "rotate", "--to", "keystore")
	require.NoError(t, err)
	assert.Contains(t, out, "already held in the OS keyring")
	assert.Equal(t, before.Salt, f.header(t).Salt)
	assert.Equal(t, "sk-test-secret-value", f.readSecret(t, f.kekFromStore(t)))
}

func (f *keysFixture) kekFromStore(t *testing.T) kek.KEK {
	t.Helper()
	k, err := f.vi.KEK(f.header(t).Salt)
	require.NoError(t, err)
	return k
}

func TestRewrapToPassphraseTwiceAndBackToKeystore(t *testing.T) {
	f := plaintextInstall(t)
	withInteractiveStdin(t, true)
	withHiddenAnswers(t, "a sufficiently long passphrase")

	_, err := runCLI(t, "config", "keys", "rotate", "--to", "passphrase")
	require.NoError(t, err)

	out, err := runCLI(t, "config", "keys", "rotate", "--to", "passphrase")
	require.NoError(t, err)
	assert.Contains(t, out, "already protected by a passphrase")

	out, err = runCLI(t, "config", "keys", "rotate", "--to", "keystore")
	require.NoError(t, err)
	assert.Contains(t, out, "held in the keystore")
	assert.Contains(t, out, "1 secret(s) verified")
	assert.Equal(t, "age-env", f.header(t).KEKType)
	assert.Equal(t, "sk-test-secret-value", f.readSecret(t, f.kekFromStore(t)))
}

func TestRewrapToPassphraseNeedsATerminal(t *testing.T) {
	f := plaintextInstall(t)
	withInteractiveStdin(t, false)

	_, err := runCLI(t, "config", "keys", "rotate", "--to", "passphrase")
	require.ErrorIs(t, err, file.ErrPassphraseNeedsTerminal)
	_, statErr := os.Stat(f.vi.Path)
	assert.NoError(t, statErr, "the plaintext identity must survive")
	assert.Equal(t, "age-env", f.header(t).KEKType)
}

func TestRewrapRejectsAPassphraseThatIsTooShort(t *testing.T) {
	f := plaintextInstall(t)
	withInteractiveStdin(t, true)
	withHiddenAnswers(t, "short")

	_, err := runCLI(t, "config", "keys", "rotate", "--to", "passphrase")
	requireExitCode(t, err, exitcode.UserError)
	_, statErr := os.Stat(f.vi.Path)
	assert.NoError(t, statErr)
}

func TestRewrapStopsWhenTheCurrentKeyCannotBeLoaded(t *testing.T) {
	f := plaintextInstall(t)
	require.NoError(t, os.Remove(f.vi.Path))

	_, err := runCLI(t, "config", "keys", "rotate", "--to", "keystore")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "the current key cannot be loaded")
}

func TestRewrapAsksForTheCurrentPassphraseOfAPassphraseKeyring(t *testing.T) {
	f := plaintextInstall(t)
	withInteractiveStdin(t, true)
	withHiddenAnswers(t, "a sufficiently long passphrase")
	_, err := runCLI(t, "config", "keys", "rotate", "--to", "passphrase")
	require.NoError(t, err)

	withHiddenAnswers(t, "the wrong passphrase")
	_, err = runCLI(t, "config", "keys", "rotate", "--to", "keystore")
	require.Error(t, err, "a wrong current passphrase must not re-wrap anything")
	h := f.header(t)
	assert.Equal(t, "passphrase", h.KEKType)
	k, err := kek.PassphraseKEK([]byte("a sufficiently long passphrase"), h.Salt, argon2.Recommended2026)
	require.NoError(t, err)
	assert.Equal(t, "sk-test-secret-value", f.readSecret(t, k))
}

func TestKeysRewrapCommandValidatesTheTarget(t *testing.T) {
	presenceTestEnv(t)
	presencetest.Approve(t)
	r := cdExec(t, newKeysRewrapCmd(), nil, "--to", "cloud")
	requireExitCode(t, r.e, exitcode.UserError)
	assert.True(t, strings.Contains(r.e.Error(), "--to must be keystore or passphrase"), r.e.Error())
}

func TestRewrapToKeystoreStopsWhenTheKeyringRefusesTheKey(t *testing.T) {
	f := plaintextInstall(t)
	f.store.StoreErr = testutil.ErrKeyringLocked

	_, err := runCLI(t, "config", "keys", "rotate", "--to", "keystore")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "store a new key in the OS keyring")
	_, statErr := os.Stat(f.vi.Path)
	assert.NoError(t, statErr, "the plaintext identity must survive")
	assert.Equal(t, "sk-test-secret-value", f.readSecret(t, f.kekFromStore(t)))
}

func TestRewrapUndoesTheNewKeyringItemWhenTheKeyringCannotBeWritten(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("directory modes do not restrict this account")
	}
	f := plaintextInstall(t)
	capturedAudit(t) // the audit log lives elsewhere, so the read-only keyring directory is what fails
	dir := filepath.Dir(paths.ResolveKeyringPath(llmcontext.DefaultLookup))
	require.NoError(t, os.Chmod(dir, 0o500))
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })

	_, err := runCLI(t, "config", "keys", "rotate", "--to", "keystore")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "keys rewrap:")
	assert.Zero(t, f.store.Len(), "the new key must not be left in the OS keyring")
	require.NoError(t, os.Chmod(dir, 0o700))
	assert.Equal(t, "age-env", f.header(t).KEKType)
	assert.Equal(t, "sk-test-secret-value", f.readSecret(t, f.kekFromStore(t)))
}

func TestRewrapOfAPassphraseKeyringNeedsATerminalForTheCurrentPassphrase(t *testing.T) {
	f := plaintextInstall(t)
	withInteractiveStdin(t, true)
	withHiddenAnswers(t, "a sufficiently long passphrase")
	_, err := runCLI(t, "config", "keys", "rotate", "--to", "passphrase")
	require.NoError(t, err)

	withInteractiveStdin(t, false)
	_, err = runCLI(t, "config", "keys", "rotate", "--to", "keystore")
	require.ErrorIs(t, err, file.ErrPassphraseNeedsTerminal)
	assert.Equal(t, "passphrase", f.header(t).KEKType)
}
