package onboardsys

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keylatch/keylatch/internal/onboarding"
)

func TestLastLine_KeepsTheEndOfAFailedCommandsOutput(t *testing.T) {
	assert.Equal(t, "denied", lastLine("starting\n\n  denied  \n"))
	assert.Equal(t, "", lastLine("   "))
}

func TestResolveExecutable_FollowsLinksToTheRealFile(t *testing.T) {
	dir, err := filepath.EvalSymlinks(t.TempDir())
	require.NoError(t, err)
	target := filepath.Join(dir, "keylatch")
	require.NoError(t, os.WriteFile(target, []byte("x"), 0o600))
	link := filepath.Join(dir, "link")
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("no symbolic links here: %v", err)
	}
	got, err := resolveExecutable(link)
	require.NoError(t, err)
	assert.Equal(t, target, got)

	_, err = resolveExecutable(filepath.Join(dir, "missing"))
	assert.Error(t, err)
}

func TestMacElevationEnv_CarriesEachCheckAsDataNotScriptText(t *testing.T) {
	env := macElevationEnv("/Applications/Keylatch.app/Contents/MacOS/keylatch", "abc123", "req text")
	joined := strings.Join(env, "\n")
	assert.Contains(t, joined, ElevateExeVar+"=/Applications/Keylatch.app/Contents/MacOS/keylatch")
	assert.Contains(t, joined, macDigestVar+"=abc123")
	assert.Contains(t, joined, macReqVar+"=req text")
	assert.Contains(t, joined, macScriptVar+"=")
	assert.NotContains(t, macAppleScript, "abc123", "the script text never holds a checked value")
	assert.True(t, strings.Contains(macRootScript, `"$got" != "$want"`), "the root script compares the digest before running anything")
}

func TestBeginInstall_ClockDecidesWhenTheCooldownEnds(t *testing.T) {
	s := fakeMachine(t, nil)
	now := s.clock()
	s.clock = func() time.Time { return now }
	require.NoError(t, s.beginInstall())
	s.endInstall(true)
	require.ErrorIs(t, s.beginInstall(), onboarding.ErrBrokerCooldown)
	s.clock = func() time.Time { return now.Add(brokerCooldown + time.Second) }
	require.NoError(t, s.beginInstall(), "the pause is over")
	s.endInstall(false)
	assert.True(t, s.declinedAt.IsZero(), "a finished install clears the pause")
}

func TestBitwardenUnlocked(t *testing.T) {
	assert.True(t, bitwardenUnlocked([]byte(`{"status":"unlocked"}`), nil))
	assert.False(t, bitwardenUnlocked([]byte(`{"status":"locked"}`), nil))
	assert.False(t, bitwardenUnlocked([]byte(`not json`), nil))
	assert.False(t, bitwardenUnlocked([]byte(`{"status":"unlocked"}`), errors.New("bw failed")))
}

func TestVaultEnv_HoldsOnlyTheProfileAndTheToolsOwnVariables(t *testing.T) {
	s := fakeMachine(t, nil)
	s.Env = func(k string) string {
		return map[string]string{"HOME": "/home/me", "BW_SESSION": "s", "AWS_SECRET_ACCESS_KEY": "x", "OP_ACCOUNT": "acct"}[k]
	}
	assert.ElementsMatch(t, []string{"HOME=/home/me", "BW_SESSION=s"}, s.vaultEnv(bwEnv))
	assert.ElementsMatch(t, []string{"HOME=/home/me", "OP_ACCOUNT=acct"}, s.vaultEnv(opEnv))
}

func TestChooseVault_UnknownVaultNamesNoBackend(t *testing.T) {
	s := fakeMachine(t, nil)
	require.ErrorIs(t, s.ChooseVault(context.Background(), "lastpass"), onboarding.ErrVaultUnknown)
}

func TestChooseVault_MissingOrLockedToolsStopBeforeAnythingIsWritten(t *testing.T) {
	missing := fakeMachine(t, nil)
	require.ErrorIs(t, missing.ChooseVault(context.Background(), "bitwarden"), onboarding.ErrVaultNotFound)

	locked := fakeMachine(t, map[string]toolAnswer{"bw": {out: `{"status":"locked"}`}})
	require.ErrorIs(t, locked.ChooseVault(context.Background(), "bitwarden"), onboarding.ErrVaultLocked)
	_, err := os.Stat(filepath.Join(locked.lookup()("KEYLATCH_CONFIG_DIR"), "config.json"))
	assert.True(t, os.IsNotExist(err), "no configuration was created")
}

func TestTryCommand_CustomHostsAndMintedProviders(t *testing.T) {
	look := func(string) string { return "" }
	argv, ok := TryCommand("a-custom-name-nobody-registered", look)
	assert.False(t, ok, "a connection with no known endpoint has no generic request")
	assert.Equal(t, []string{"run", "a-custom-name-nobody-registered", "--", "<provider command>"}, argv)
}

func TestHostRuntime_UnknownConnectionUsesTheGateway(t *testing.T) {
	s := fakeMachine(t, nil)
	assert.Equal(t, "gateway", s.hostRuntime("a-custom-name-nobody-registered"))
}

func TestLimitWriter_KeepsTheStartAndAcceptsTheRest(t *testing.T) {
	var buf bytes.Buffer
	w := &limitWriter{w: &buf, left: 5}
	n, err := w.Write([]byte("abcdefgh"))
	require.NoError(t, err)
	assert.Equal(t, 8, n, "the writer reports everything written, so the command is not stopped")
	n, err = w.Write([]byte("ij"))
	require.NoError(t, err)
	assert.Equal(t, 2, n)
	assert.Equal(t, "abcde", buf.String())
}
