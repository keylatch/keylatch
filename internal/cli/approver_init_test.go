package cli

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/keylatch/keylatch/internal/exitcode"
	"github.com/keylatch/keylatch/internal/gateway/approval"
	"github.com/keylatch/keylatch/internal/llmcontext"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// approverInitEnv isolates the config dir and makes the session interactive
// with a cheap key derivation.
func approverInitEnv(t *testing.T) string {
	t.Helper()
	withCheapApproverKDF(t)
	dir := presenceTestEnv(t)
	withInteractiveStdin(t, true)
	return filepath.Join(dir, "approver.json")
}

func writeApproverKey(t *testing.T, path, pass string) {
	t.Helper()
	key, priv, err := approval.NewApproverKey([]byte(pass), approverKDFParams)
	require.NoError(t, err)
	clear(priv)
	require.NoError(t, approval.SaveApproverKey(path, key))
}

func unlocks(t *testing.T, path, pass string) bool {
	t.Helper()
	key, err := approval.LoadApproverKey(path)
	require.NoError(t, err)
	_, err = key.Unlock([]byte(pass))
	return err == nil
}

func TestApproveInitSetsThePassphrase(t *testing.T) {
	path := approverInitEnv(t)
	withHiddenAnswers(t, "a fresh passphrase", "a fresh passphrase")

	r := cdExec(t, newApproveInitCmd(), nil)
	require.NoError(t, r.e)
	assert.Contains(t, r.out, "approver passphrase set ("+path+")")
	assert.True(t, unlocks(t, path, "a fresh passphrase"))
	assert.NotContains(t, r.out+r.err, "a fresh passphrase")
}

func TestApproveInitChangeNeedsTheCurrentPassphrase(t *testing.T) {
	path := approverInitEnv(t)
	writeApproverKey(t, path, "the old passphrase")

	withHiddenAnswers(t, "the old passphrase", "the new passphrase", "the new passphrase")
	r := cdExec(t, newApproveInitCmd(), nil)
	require.NoError(t, r.e)
	assert.True(t, unlocks(t, path, "the new passphrase"))
	assert.False(t, unlocks(t, path, "the old passphrase"), "decisions signed with the old passphrase must stop verifying")

	withHiddenAnswers(t, "not the passphrase", "another new one", "another new one")
	r = cdExec(t, newApproveInitCmd(), nil)
	requireExitCode(t, r.e, exitcode.SecurityBlock)
	assert.Contains(t, r.e.Error(), "KL-4107")
	assert.True(t, unlocks(t, path, "the new passphrase"), "a wrong current passphrase must change nothing")
}

func TestApproveInitRefusals(t *testing.T) {
	t.Run("agent session", func(t *testing.T) {
		path := approverInitEnv(t)
		t.Setenv("CLAUDECODE", "1")
		r := cdExec(t, newApproveInitCmd(), nil)
		requireExitCode(t, r.e, exitcode.SecurityBlock)
		assert.Contains(t, r.e.Error(), "KL-4101")
		_, err := os.Stat(path)
		assert.True(t, os.IsNotExist(err))
	})
	t.Run("no terminal", func(t *testing.T) {
		path := approverInitEnv(t)
		withInteractiveStdin(t, false)
		r := cdExec(t, newApproveInitCmd(), nil)
		requireExitCode(t, r.e, exitcode.SecurityBlock)
		assert.Contains(t, r.e.Error(), "KL-4105")
		_, err := os.Stat(path)
		assert.True(t, os.IsNotExist(err))
	})
	t.Run("passphrases differ", func(t *testing.T) {
		path := approverInitEnv(t)
		withHiddenAnswers(t, "one passphrase", "another passphrase")
		r := cdExec(t, newApproveInitCmd(), nil)
		requireExitCode(t, r.e, exitcode.UserError)
		assert.Contains(t, r.e.Error(), "do not match")
		_, err := os.Stat(path)
		assert.True(t, os.IsNotExist(err))
	})
	t.Run("passphrase too weak to derive a key", func(t *testing.T) {
		path := approverInitEnv(t)
		withHiddenAnswers(t, "", "")
		r := cdExec(t, newApproveInitCmd(), nil)
		require.Error(t, r.e)
		assert.Contains(t, r.e.Error(), "KL-4108")
		_, err := os.Stat(path)
		assert.True(t, os.IsNotExist(err))
	})
	t.Run("unreadable key file", func(t *testing.T) {
		path := approverInitEnv(t)
		require.NoError(t, os.WriteFile(path, []byte("{"), 0o600))
		r := cdExec(t, newApproveInitCmd(), nil)
		requireExitCode(t, r.e, exitcode.SecurityBlock)
		assert.Contains(t, r.e.Error(), "cannot read the approver key")
		data, err := os.ReadFile(path)
		require.NoError(t, err)
		assert.Equal(t, "{", string(data), "a key that cannot be read is left for the person to move aside")
	})
	t.Run("key cannot be saved", func(t *testing.T) {
		path := approverInitEnv(t)
		require.NoError(t, os.Mkdir(path, 0o700))
		withHiddenAnswers(t, "a fresh passphrase", "a fresh passphrase")
		r := cdExec(t, newApproveInitCmd(), nil)
		require.Error(t, r.e)
	})
}

func TestApproveInitPromptFailures(t *testing.T) {
	for _, tc := range []struct {
		name     string
		existing bool
		failAt   int
	}{
		{"current passphrase", true, 0},
		{"new passphrase", false, 0},
		{"repeat passphrase", false, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := approverInitEnv(t)
			if tc.existing {
				writeApproverKey(t, path, "the old passphrase")
			}
			calls := 0
			prev := promptHiddenFn
			promptHiddenFn = func() ([]byte, error) {
				calls++
				if calls-1 == tc.failAt {
					return nil, errors.New("terminal closed")
				}
				return []byte("a fresh passphrase"), nil
			}
			t.Cleanup(func() { promptHiddenFn = prev })

			r := cdExec(t, newApproveInitCmd(), nil)
			requireExitCode(t, r.e, exitcode.SecurityBlock)
			assert.Contains(t, r.e.Error(), "reading the passphrase")
		})
	}
}

func TestUnlockApproverRefusals(t *testing.T) {
	path := approverInitEnv(t)

	_, err := unlockApprover("approve", "KL-1", "KL-2")
	requireExitCode(t, err, exitcode.UserError)
	assert.Contains(t, err.Error(), "no approver passphrase is set")

	require.NoError(t, os.WriteFile(path, []byte("{"), 0o600))
	_, err = unlockApprover("approve", "KL-1", "KL-2")
	requireExitCode(t, err, exitcode.SecurityBlock)
	assert.Contains(t, err.Error(), "cannot read the approver key")
	require.NoError(t, os.Remove(path))

	writeApproverKey(t, path, "the right passphrase")
	withHiddenAnswers(t, "the wrong passphrase")
	_, err = unlockApprover("approve", "KL-1", "KL-2")
	requireExitCode(t, err, exitcode.SecurityBlock)
	assert.Contains(t, err.Error(), "KL-2")

	prev := promptHiddenFn
	promptHiddenFn = func() ([]byte, error) { return nil, errors.New("terminal closed") }
	t.Cleanup(func() { promptHiddenFn = prev })
	_, err = unlockApprover("approve", "KL-1", "KL-2")
	requireExitCode(t, err, exitcode.SecurityBlock)
	assert.Contains(t, err.Error(), "reading the approver passphrase")

	withHiddenAnswers(t, "the right passphrase")
	priv, err := unlockApprover("approve", "KL-1", "KL-2")
	require.NoError(t, err)
	assert.NotEmpty(t, priv)
	assert.Equal(t, filepath.Join(filepath.Dir(path), "approver.json"), approverKeyPath(llmcontext.DefaultLookup))
}

func TestPrintApprovalSummaryShowsNotesAndPlansWithoutControlCharacters(t *testing.T) {
	ar := &approval.ApprovalRequest{
		Token:       "tok123",
		Actor:       "agent\x1b[31m",
		Connection:  "github",
		Capability:  "api",
		RequestHash: "abc",
		Note:        "deploy\r\nnow",
		Plan:        "step one\nstep \u202etwo",
		CreatedAt:   time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC),
		ExpiresAt:   time.Date(2026, 1, 2, 4, 4, 5, 0, time.UTC),
	}
	var buf bytes.Buffer
	printApprovalSummary(&buf, ar)
	out := buf.String()
	assert.Contains(t, out, "Request tok123")
	assert.Contains(t, out, "actor:         agent[31m")
	assert.Contains(t, out, "note:          deploynow")
	assert.Contains(t, out, "    step one\n    step two\n")
	assert.Contains(t, out, "requested:     2026-01-02T03:04:05Z")
	assert.Contains(t, out, "expires:       2026-01-02T04:04:05Z")
	assert.NotContains(t, out, "\x1b")
	assert.NotContains(t, out, "\u202e")
}

func TestApproveInitReportsAKeyThatCannotBeSaved(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("directory modes do not restrict this account")
	}
	path := approverInitEnv(t)
	dir := filepath.Dir(path)
	require.NoError(t, os.Chmod(dir, 0o500))
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
	withHiddenAnswers(t, "a fresh passphrase", "a fresh passphrase")

	r := cdExec(t, newApproveInitCmd(), nil)
	requireExitCode(t, r.e, exitcode.OperationFailed)
	assert.Contains(t, r.e.Error(), "KL-4108")
	_, err := os.Stat(path)
	assert.True(t, os.IsNotExist(err))
}
