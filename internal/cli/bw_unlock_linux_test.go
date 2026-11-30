//go:build linux

package cli

import (
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/keylatch/keylatch/internal/backend/bw"
	"github.com/keylatch/keylatch/internal/config"
	"github.com/keylatch/keylatch/internal/crypto/kek"
	"github.com/keylatch/keylatch/internal/exitcode"
	"github.com/keylatch/keylatch/internal/llmcontext"
	"github.com/keylatch/keylatch/internal/paths"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// bwUnlockSetup isolates the config, puts a fake bw on KEYLATCH_BW_BIN, gives
// the session cache a test key and answers the master password prompt.
func bwUnlockSetup(t *testing.T, password string) (dir string) {
	t.Helper()
	cdIsolate(t)
	bin, dir := cdFakeVendor(t, "bw")
	t.Setenv("KEYLATCH_BW_BIN", bin)
	identity := filepath.Join(t.TempDir(), "identity")
	caWriteIdentity(t, identity)
	key, err := kek.AgeIdentityKEKFromPath(identity, make([]byte, 32))
	require.NoError(t, err)
	prevKEK, prevPrompt := bwSessionKEK, promptHiddenFn
	bwSessionKEK = func(llmcontext.Lookup) (kek.KEK, error) { return key, nil }
	promptHiddenFn = func() ([]byte, error) { return []byte(password), nil }
	t.Cleanup(func() { bwSessionKEK, promptHiddenFn = prevKEK, prevPrompt })
	ccPTY(t)
	return dir
}

func TestSetupVaultBitwardenUnlockSealsTheSession(t *testing.T) {
	dir := bwUnlockSetup(t, "correct horse")
	token := "cd-token-" + strings.Repeat("t", 12)
	cdRespond(t, dir, "unlock---raw", token+"\n", "", 0)

	out, errOut, err := caRun(t, nil, "setup", "vault", "bitwarden", "--ttl", "30m")
	require.NoError(t, err, errOut)
	assert.Contains(t, out, "Bitwarden vault unlocked; session kept sealed (expires in 30m0s)")
	assert.NotContains(t, out+errOut, token)
	assert.Equal(t, "correct horse", cdStdin(t, dir, "unlock---raw"), "the password goes to bw on stdin")
	for _, c := range cdCalls(t, dir) {
		assert.NotContains(t, c, "correct horse", "the password must never be an argument")
	}

	st, err := bw.StatSession(llmcontext.DefaultLookup)
	require.NoError(t, err)
	assert.True(t, st.Present)
	assert.False(t, st.Expired)
}

func TestSetupVaultBitwardenUnlockFailures(t *testing.T) {
	cases := []struct {
		name    string
		stderr  string
		wantErr string
	}{
		{"wrong master password", "Master password is invalid. Try again.", "invalid master password"},
		{"other bw failure", "boom", "unlock failed:"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := bwUnlockSetup(t, "pw")
			cdRespond(t, dir, "unlock---raw", "", tc.stderr, 1)
			_, errOut, err := caRun(t, nil, "setup", "vault", "bitwarden")
			require.Error(t, err)
			assert.Equal(t, exitcode.BackendUnavailable, exitOf(err))
			assert.Contains(t, errOut, tc.wantErr)
			st, statErr := bw.StatSession(llmcontext.DefaultLookup)
			require.NoError(t, statErr)
			assert.False(t, st.Present, "a failed unlock must not leave a session")
		})
	}
}

func TestSetupVaultBitwardenUnlockRefusals(t *testing.T) {
	t.Run("ttl above the maximum", func(t *testing.T) {
		dir := bwUnlockSetup(t, "pw")
		cdRespond(t, dir, "unlock---raw", "tok", "", 0)
		_, errOut, err := caRun(t, nil, "setup", "vault", "bitwarden", "--ttl", "9h")
		require.Error(t, err)
		assert.Equal(t, exitcode.UserError, exitOf(err))
		assert.Contains(t, errOut, "at most 8h0m0s")
		assert.Empty(t, cdCalls(t, dir), "bw must not run")
	})
	t.Run("prompt cannot be read", func(t *testing.T) {
		bwUnlockSetup(t, "pw")
		promptHiddenFn = func() ([]byte, error) { return nil, errors.New("no tty") }
		_, errOut, err := caRun(t, nil, "setup", "vault", "bitwarden")
		require.Error(t, err)
		assert.Equal(t, exitcode.UserError, exitOf(err))
		assert.Contains(t, errOut, "failed to read master password")
	})
	t.Run("session cannot be kept", func(t *testing.T) {
		dir := bwUnlockSetup(t, "pw")
		cdRespond(t, dir, "unlock---raw", "tok", "", 0)
		bwSessionKEK = func(llmcontext.Lookup) (kek.KEK, error) { return nil, errors.New("no vault key") }
		_, errOut, err := caRun(t, nil, "setup", "vault", "bitwarden")
		require.Error(t, err)
		assert.Equal(t, exitcode.OperationFailed, exitOf(err))
		assert.Contains(t, errOut, "unlocked but failed to keep the session")
		assert.NotContains(t, errOut, "tok\n")
	})
	t.Run("bw is not installed", func(t *testing.T) {
		bwUnlockSetup(t, "pw")
		cdEmptyPath(t)
		t.Setenv("KEYLATCH_BW_BIN", "")
		_, errOut, err := caRun(t, nil, "setup", "vault", "bitwarden")
		require.Error(t, err)
		assert.Equal(t, exitcode.BackendUnavailable, exitOf(err))
		assert.Contains(t, errOut, "Bitwarden CLI not available")
	})
}

func TestSetupVaultBitwardenUnlockUsesTheConfiguredSessionLifetime(t *testing.T) {
	dir := bwUnlockSetup(t, "pw")
	cdRespond(t, dir, "unlock---raw", "tok\n", "", 0)
	cfg := config.Default()
	cfg.BW = &config.BWConfig{SessionTTL: "2h"}
	require.NoError(t, config.Save(paths.Config(llmcontext.DefaultLookup), cfg))

	out, errOut, err := caRun(t, nil, "setup", "vault", "bitwarden")
	require.NoError(t, err, errOut)
	assert.Contains(t, out, "expires in 2h0m0s")
	assert.Equal(t, 2*time.Hour, configuredBWSessionTTL(cfg))
	assert.Equal(t, bw.DefaultSessionTTL, configuredBWSessionTTL(config.Config{BW: &config.BWConfig{SessionTTL: "soon"}}))
}

func TestReadPasswordFromATerminalAndFromAPipe(t *testing.T) {
	ctl := ccPTY(t)
	go func() {
		time.Sleep(50 * time.Millisecond)
		_, _ = ctl.Write([]byte("typed value\r\n"))
	}()
	var out strings.Builder
	got, err := readPasswordFromTerminal(&out)
	require.NoError(t, err)
	assert.Equal(t, "typed value", string(got))
}

func TestSetupVaultBitwardenUnlockRefusesAnInsecureServer(t *testing.T) {
	dir := bwUnlockSetup(t, "pw")
	t.Setenv("KEYLATCH_BW_SERVER", "http://insecure.example")
	_, errOut, err := caRun(t, nil, "setup", "vault", "bitwarden")
	require.Error(t, err)
	assert.Equal(t, exitcode.UserError, exitOf(err))
	assert.Contains(t, errOut, "server URL must use https://")
	assert.Empty(t, cdCalls(t, dir))
}
