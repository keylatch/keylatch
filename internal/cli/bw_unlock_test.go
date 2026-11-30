package cli

import (
	"testing"

	"github.com/keylatch/keylatch/internal/exitcode"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSetupVaultBitwardenUnlockNeedsATerminal(t *testing.T) {
	dir := cdIsolate(t)
	bin, calls := cdFakeVendor(t, "bw")
	t.Setenv("KEYLATCH_BW_BIN", bin)
	t.Setenv("KEYLATCH_CONFIG_DIR", dir)

	_, errOut, err := caRun(t, nil, "setup", "vault", "bitwarden")
	require.Error(t, err)
	assert.Equal(t, exitcode.UserError, exitOf(err))
	assert.Contains(t, errOut, "requires an interactive terminal")
	assert.Empty(t, cdCalls(t, calls), "bw must not run without a terminal")
}

func TestSetupVaultBitwardenUnlockIsBlockedInAnAgentSession(t *testing.T) {
	cdIsolate(t)
	t.Setenv("CLAUDECODE", "1")
	_, errOut, err := caRun(t, nil, "setup", "vault", "bitwarden")
	require.Error(t, err)
	assert.Equal(t, exitcode.SecurityBlock, exitOf(err))
	assert.Contains(t, errOut, "blocked in LLM session")
}
