package cli

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/keylatch/keylatch/internal/audit"
	"github.com/keylatch/keylatch/internal/backend"
	"github.com/keylatch/keylatch/internal/crypto/envelope"
	"github.com/keylatch/keylatch/internal/customsecret"
	"github.com/keylatch/keylatch/internal/exitcode"
	"github.com/keylatch/keylatch/internal/gateway/approval"
	"github.com/keylatch/keylatch/internal/llmcontext"
	"github.com/keylatch/keylatch/internal/paths"
	"github.com/keylatch/keylatch/internal/registry"
	"github.com/keylatch/keylatch/internal/vault"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// secretApprover configures an approver passphrase in the fixture's config dir
// and makes stdin look like a terminal.
func secretApprover(t *testing.T, f *caFixture) {
	t.Helper()
	withCheapApproverKDF(t)
	key, _, err := approval.NewApproverKey([]byte(testApproverPassphrase), approverKDFParams)
	require.NoError(t, err)
	require.NoError(t, approval.SaveApproverKey(filepath.Join(f.configDir, "approver.json"), key))
	withHiddenAnswers(t, testApproverPassphrase)
	prev := interactiveStdin
	interactiveStdin = func() bool { return true }
	t.Cleanup(func() { interactiveStdin = prev })
}

func valueExists(t *testing.T, f *caFixture, path string) bool {
	t.Helper()
	ctx := audit.WithEmitter(context.Background(), discardAudit{})
	_, err := vault.Get(ctx, path, f.cfg, f.env)
	return err == nil
}

// routed reports whether a fresh registry load would serve the secret.
func routed(t *testing.T, name string) bool {
	t.Helper()
	require.NoError(t, registry.InitFromConfig(context.Background(), llmcontext.DefaultLookup))
	registerCustomSecrets(llmcontext.DefaultLookup)
	_, err := registry.Get(name)
	return err == nil
}

func TestWrongPassphraseOnAddWritesNothing(t *testing.T) {
	f := caNewVault(t, envelope.XChaCha20Poly1305)
	secretApprover(t, f)
	withHiddenAnswers(t, "wrong passphrase")

	_, _, err := caRun(t, caStdinFile(t, secretTestValue), secretAddArgs("--value-stdin")...)
	require.Error(t, err)
	_, statErr := os.Stat(paths.CustomSecrets(llmcontext.DefaultLookup))
	assert.True(t, os.IsNotExist(statErr))
	assert.False(t, valueExists(t, f, customsecret.ValuePath("acme")))
}

func backendMeta(path string) backend.Meta {
	return backend.Meta{Path: path, Backend: "file", Version: 1}
}

func TestShortValueIsRefused(t *testing.T) {
	f := secretFixture(t)
	_, _, err := caRun(t, caStdinFile(t, "short"), secretAddArgs("--value-stdin")...)
	require.Error(t, err)
	assert.False(t, valueExists(t, f, customsecret.ValuePath("acme")))
}

// A custom secret decides where a credential may be sent, so only a person at
// a terminal who holds the approver passphrase can add one: an agent session, a
// pipe and a missing passphrase are all refused outright, and nothing is left
// pending.
func TestCustomSecretAddIsRefusedWithoutAHumanAtATerminal(t *testing.T) {
	caNewVault(t, envelope.XChaCha20Poly1305)
	withInteractiveStdin(t, false)
	stdin := caStdinFile(t, caSecret("custom"))
	_, _, err := caRun(t, stdin, "connection", "add", "acme", "--custom", "--value-stdin", "--host", "api.acme.example", "--header", "Authorization: Bearer {value}")
	var cliErr *CLIError
	require.ErrorAs(t, err, &cliErr)
	assert.Equal(t, exitcode.SecurityBlock, cliErr.Code)
	pending, perr := customsecret.Pending(paths.CustomSecrets(llmcontext.DefaultLookup))
	require.NoError(t, perr)
	assert.Empty(t, pending)
	secrets, lerr := customsecret.Load(paths.CustomSecrets(llmcontext.DefaultLookup))
	require.NoError(t, lerr)
	assert.Empty(t, secrets)

	withInteractiveStdin(t, true)
	caSetLLMSession(t)
	_, _, err = caRun(t, caStdinFile(t, caSecret("custom2")), "connection", "add", "acme", "--custom", "--value-stdin", "--host", "api.acme.example", "--header", "Authorization: Bearer {value}")
	require.ErrorAs(t, err, &cliErr)
	assert.Equal(t, exitcode.SecurityBlock, cliErr.Code)
}
