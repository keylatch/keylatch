package cli

import (
	"errors"
	"testing"

	"github.com/keylatch/keylatch/internal/backend/file"
	"github.com/keylatch/keylatch/internal/exitcode"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestAskVaultPassphrase(t *testing.T) {
	withInteractiveStdin(t, false)
	_, err := askVaultPassphrase()
	assert.ErrorIs(t, err, file.ErrPassphraseNeedsTerminal)

	withInteractiveStdin(t, true)
	withHiddenAnswers(t, "a typed passphrase")
	pass, err := askVaultPassphrase()
	require.NoError(t, err)
	assert.Equal(t, "a typed passphrase", string(pass))

	withHiddenAnswers(t, "")
	_, err = askVaultPassphrase()
	assert.ErrorContains(t, err, "empty")

	prev := promptHiddenFn
	promptHiddenFn = func() ([]byte, error) { return nil, errors.New("terminal closed") }
	t.Cleanup(func() { promptHiddenFn = prev })
	_, err = askVaultPassphrase()
	assert.ErrorContains(t, err, "terminal closed")
}

func TestChooseVaultPassphrase(t *testing.T) {
	withInteractiveStdin(t, false)
	_, err := chooseVaultPassphrase()
	assert.ErrorIs(t, err, file.ErrPassphraseNeedsTerminal)

	withInteractiveStdin(t, true)
	withHiddenAnswers(t, "a long enough one", "a long enough one")
	pass, err := chooseVaultPassphrase()
	require.NoError(t, err)
	assert.Equal(t, "a long enough one", string(pass))

	withHiddenAnswers(t, "short")
	_, err = chooseVaultPassphrase()
	requireExitCode(t, err, exitcode.UserError)
	assert.ErrorContains(t, err, "at least 10 characters")

	withHiddenAnswers(t, "a long enough one", "a different one!!")
	_, err = chooseVaultPassphrase()
	requireExitCode(t, err, exitcode.UserError)
	assert.ErrorContains(t, err, "do not match")

	for failAt := 0; failAt < 2; failAt++ {
		calls := 0
		prev := promptHiddenFn
		promptHiddenFn = func() ([]byte, error) {
			calls++
			if calls-1 == failAt {
				return nil, errors.New("terminal closed")
			}
			return []byte("a long enough one"), nil
		}
		_, err = chooseVaultPassphrase()
		promptHiddenFn = prev
		assert.ErrorContains(t, err, "terminal closed")
	}
}

func TestVaultPassphraseOptionNeedsATerminal(t *testing.T) {
	withInteractiveStdin(t, false)
	assert.Nil(t, vaultPassphraseOption())
	withInteractiveStdin(t, true)
	assert.NotNil(t, vaultPassphraseOption())
}
