package cli_test

import (
	"bytes"
	"context"
	"os"
	"testing"

	"github.com/keylatch/keylatch/internal/cli"
	"github.com/keylatch/keylatch/internal/registry"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// runHelpTopic executes `keylatch help <topic>` via the real root command
// tree and returns the captured stdout output.
func runHelpTopic(t *testing.T, topic string) string {
	t.Helper()
	root := cli.NewRootCommand()
	var buf bytes.Buffer
	root.SetOut(&buf)
	root.SetErr(&buf)
	root.SetArgs([]string{"help", topic})
	err := root.ExecuteContext(context.Background())
	require.NoError(t, err, "help %s must not return an error", topic)
	return buf.String()
}

// TestHelpTopicModes verifies the modes topic prints non-empty content.
func TestHelpTopicModes(t *testing.T) {
	out := runHelpTopic(t, "modes")
	assert.NotEmpty(t, out, "modes topic must produce output")
	assert.Contains(t, out, "gateway", "modes output must include gateway mode")
	assert.NotContains(t, out, "classic", "modes output must not list the removed classic runtimes")
}

// TestHelpTopicBackends verifies the backends topic prints the capabilities matrix.
func TestHelpTopicBackends(t *testing.T) {
	out := runHelpTopic(t, "backends")
	assert.NotEmpty(t, out, "backends topic must produce output")
	assert.Contains(t, out, "keychain", "backends output must include keychain backend")
	assert.Contains(t, out, "file", "backends output must include file backend")
}

// TestHelpTopicProviders verifies the providers topic produces non-empty output.
// When the registry has no providers (test environment without bootstrap), it
// prints the "No providers registered" message — still non-empty.
func TestHelpTopicProviders(t *testing.T) {
	// Initialise registry so providers are available.
	registryTestSetup(t)

	out := runHelpTopic(t, "providers")
	assert.NotEmpty(t, out, "providers topic must produce output")
}

// TestHelpTopicSecurity verifies the security topic prints the six-point model.
func TestHelpTopicSecurity(t *testing.T) {
	out := runHelpTopic(t, "security")
	assert.NotEmpty(t, out, "security topic must produce output")
	assert.Contains(t, out, "LLM session detection", "security output must include LLM session detection")
	assert.Contains(t, out, "gateway", "security output must mention gateway isolation")
}

// TestHelpTopicTroubleshooting verifies the troubleshooting topic prints top issues and error ranges.
func TestHelpTopicTroubleshooting(t *testing.T) {
	out := runHelpTopic(t, "troubleshooting")
	assert.NotEmpty(t, out, "troubleshooting topic must produce output")
	assert.Contains(t, out, "Daemon not running", "troubleshooting output must include daemon issue")
	assert.Contains(t, out, "Backend unavailable", "troubleshooting output must include backend issue")
	assert.Contains(t, out, "KL-0500", "troubleshooting output must include KL-0500 security range")
	assert.Contains(t, out, "keylatch doctor", "troubleshooting output must reference keylatch doctor")
}

// registryTestSetup initialises the registry for CLI command tests.
func registryTestSetup(t *testing.T) {
	t.Helper()
	require.NoError(t, registry.InitFromConfig(context.Background(), func(key string) string {
		return os.Getenv(key)
	}), "InitFromConfig must succeed")
}
