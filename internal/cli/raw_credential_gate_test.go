package cli

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/keylatch/keylatch/internal/config"
	"github.com/keylatch/keylatch/internal/llmcontext"
	"github.com/keylatch/keylatch/internal/paths"
	"github.com/keylatch/keylatch/internal/testutil"
	"github.com/stretchr/testify/require"
)

// sessionClaimEnv holds every environment value a caller could set to claim
// a verified session: variables an earlier session check trusted, a socket
// path that does not answer, and a ticket nobody signed.
func sessionClaimEnv(t *testing.T) map[string]string {
	return map[string]string{
		"KEYLATCH_ALLOW_UNVERIFIED_SESSION": "1",
		"KEYLATCH_LLM_TICKET":               "anything",
		"KEYLATCH_DAEMON_SOCKET":            filepath.Join(t.TempDir(), "missing.sock"),
		llmcontext.TicketEnv:                "forged.ticket.value",
	}
}

// isolatedGateEnv points HOME and the operator's home at a fresh directory
// and returns the default config path inside it.
func isolatedGateEnv(t *testing.T) string {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("KEYLATCH_CONFIG_DIR", filepath.Join(home, "override"))
	t.Setenv("KEYLATCH_KEYRING_DIR", "")
	testutil.ClearLLMSessionEnv(t)
	withOperatorHome(t, home)
	return paths.DefaultConfig(home)
}

func TestRawCredentialGateIgnoresSessionClaims(t *testing.T) {
	cfgPath := isolatedGateEnv(t)
	for k, v := range sessionClaimEnv(t) {
		t.Setenv(k, v)
	}

	gate := func() error {
		return RequireRawCredentialOptIn(true, configAllowsUnverifiedSession())
	}

	require.ErrorIs(t, gate(), errRawCredentialExposure, "no config file")

	require.NoError(t, os.MkdirAll(filepath.Dir(cfgPath), 0o700))
	require.NoError(t, os.WriteFile(cfgPath, []byte("{not json"), 0o600))
	require.ErrorIs(t, gate(), errRawCredentialExposure, "unreadable config")

	cfg := config.Default()
	require.NoError(t, config.Save(cfgPath, cfg))
	require.ErrorIs(t, gate(), errRawCredentialExposure, "config without the opt-in")

	cfg.AllowUnverifiedSession = true
	require.NoError(t, config.Save(cfgPath, cfg))
	require.NoError(t, gate(), "only the operator's config opt-in opens the gate")
}

func TestRawCredentialGateIgnoresValidTicket(t *testing.T) {
	isolatedGateEnv(t)
	raw, err := issueLaunchTicket(llmcontext.DefaultLookup, "claude-code")
	require.NoError(t, err)
	t.Setenv(llmcontext.TicketEnv, raw)

	require.ErrorIs(t,
		RequireRawCredentialOptIn(true, configAllowsUnverifiedSession()),
		errRawCredentialExposure, "a signed ticket marks an agent; it never opens a raw-credential path")
}
