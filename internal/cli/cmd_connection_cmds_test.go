package cli

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keylatch/keylatch/internal/crypto/envelope"
	"github.com/keylatch/keylatch/internal/customsecret"
	"github.com/keylatch/keylatch/internal/exitcode"
	"github.com/keylatch/keylatch/internal/llmcontext"
	"github.com/keylatch/keylatch/internal/paths"
)

const connectionTestKey = "sk-ant-0123456789abcdef0123456789\n"

func addOpenAI(t *testing.T, extra ...string) {
	t.Helper()
	args := append([]string{"connection", "add", "openai", "--no-test", "-f", "api_key=@-"}, extra...)
	_, errOut, err := caRun(t, strings.NewReader(connectionTestKey), args...)
	require.NoError(t, err, errOut)
}

func TestConnectionShowMasksTheValueAndNamesTheClass(t *testing.T) {
	caNewVault(t, envelope.XChaCha20Poly1305)
	addOpenAI(t, "--class", "dev")

	out, _, err := caRun(t, nil, "connection", "show", "openai")
	require.NoError(t, err)
	assert.Contains(t, out, "Provider:     openai")
	assert.Contains(t, out, "Class:        dev")
	assert.Contains(t, out, "api_key: ****")
	assert.NotContains(t, out, "sk-ant-")

	out, _, err = caRun(t, nil, "connection", "show", "openai", "--json")
	require.NoError(t, err)
	var doc struct {
		Class  string            `json:"class"`
		Masked map[string]string `json:"masked_fields"`
	}
	require.NoError(t, json.Unmarshal([]byte(out), &doc))
	assert.Equal(t, "dev", doc.Class)
	assert.Equal(t, "****", doc.Masked["api_key"])
}

func TestConnectionAddLocalOnlyChangesAnExistingField(t *testing.T) {
	caNewVault(t, envelope.XChaCha20Poly1305)
	addOpenAI(t, "--class", "dev")

	out, _, err := caRun(t, nil, "connection", "add", "openai", "--local-only", "api_key=ephemeral")
	require.NoError(t, err)
	assert.Contains(t, out, "openai.api_key local-only: ephemeral")

	out, _, err = caRun(t, nil, "connection", "show", "openai", "--json")
	require.NoError(t, err)
	assert.Contains(t, out, `"local_only":{"api_key":"ephemeral"}`)
	out, _, err = caRun(t, nil, "connection", "show", "openai")
	require.NoError(t, err)
	assert.Contains(t, out, "api_key: ")
	assert.Contains(t, out, "(local-only: ephemeral)")

	out, _, err = caRun(t, nil, "connection", "add", "openai", "--local-only", "api_key=none")
	require.NoError(t, err)
	assert.Contains(t, out, "openai.api_key local-only: none")

	_, _, err = caRun(t, nil, "connection", "add", "openai", "--local-only", "api_key")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "--local-only takes FIELD=MODE")
}

func TestConnectionRemoveDeletesAProvider(t *testing.T) {
	caNewVault(t, envelope.XChaCha20Poly1305)
	addOpenAI(t)
	out, _, err := caRun(t, nil, "connection", "remove", "openai")
	require.NoError(t, err)
	assert.Contains(t, out, "openai — disconnected")
	list, _, err := caRun(t, nil, "connection", "list", "--json")
	require.NoError(t, err)
	assert.NotContains(t, list, `"provider":"openai"`)
}

func TestConnectionAddExpiryNeedsAStoredField(t *testing.T) {
	caNewVault(t, envelope.XChaCha20Poly1305)
	_, _, err := caRun(t, nil, "connection", "add", "--expires-at", "2031-01-01T00:00:00Z")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "--expires-at needs the connection name")

	_, _, err = caRun(t, nil, "connection", "add", "openai", "--expires-at", "next week")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "--expires-at must be RFC3339")

	_, _, err = caRun(t, strings.NewReader(connectionTestKey), "connection", "add", "openai", "--no-test", "-f", "api_key=@-", "--expires-at", "2031-01-01T00:00:00Z")
	require.Error(t, err)
	assert.Equal(t, exitcode.OperationFailed, caExitCode(err))
	assert.Contains(t, err.Error(), "stores no field to attach an expiry to")
}

func TestConnectionAddRecordsTheExpiryOfAVersionedField(t *testing.T) {
	f := caNewVault(t, envelope.XChaCha20Poly1305)
	path := "default/ai/openai/api_key"
	f.rotate(t, path, []byte("sk-ant-first-0123456789abcdef"))

	_, errOut, err := caRun(t, strings.NewReader(connectionTestKey), "connection", "add", "openai", "--no-test", "-f", "api_key=@-", "--expires-at", "2031-01-01T00:00:00Z")
	require.NoError(t, err, errOut)
	m := f.meta(t, path)
	require.NotNil(t, m.ExpiresAt)
	assert.Equal(t, 2031, m.ExpiresAt.Year())
}

func TestConnectionRollbackRestoresThePreviousVersion(t *testing.T) {
	f := caNewVault(t, envelope.XChaCha20Poly1305)
	path := "default/ai/openai/api_key"

	_, _, err := caRun(t, nil, "connection", "rollback", "nope", "--force")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "not a provider template or a catalog app")

	f.rotate(t, path, []byte("sk-ant-first-0123456789abcdef"))
	_, _, err = caRun(t, nil, "connection", "rollback", "openai", "--force")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "no earlier version to roll back to")

	f.rotate(t, path, []byte("sk-ant-second-0123456789abcde"))
	require.Equal(t, 2, f.meta(t, path).CurrentVersion)

	_, _, err = caRun(t, strings.NewReader("n\n"), "connection", "rollback", "openai")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "aborted")
	assert.Equal(t, 2, f.meta(t, path).CurrentVersion, "a declined rollback changes nothing")

	out, _, err := caRunAudited(t, strings.NewReader("y\n"), "connection", "rollback", "openai")
	require.NoError(t, err)
	assert.Contains(t, out, "rolled back 1 field(s) of openai")
	assert.Equal(t, 3, f.meta(t, path).CurrentVersion, "a rollback adds a version")
}

func TestConnectionRollbackIsHumanOnly(t *testing.T) {
	caNewVault(t, envelope.XChaCha20Poly1305)
	caSetLLMSession(t)
	_, _, err := caRun(t, nil, "connection", "rollback", "openai", "--force")
	assertSecurityBlock(t, err)
}

func TestConnectionShowAndRemoveACustomSecret(t *testing.T) {
	f := secretFixture(t)
	_, errOut, err := caRun(t, caStdinFile(t, secretTestValue), secretAddArgs("--value-stdin", "--base-url-env", "ACME_BASE_URL")...)
	require.NoError(t, err, errOut)

	out, _, err := caRun(t, nil, "connection", "show", "acme")
	require.NoError(t, err)
	for _, want := range []string{"name:        acme", "kind:        custom secret", "hosts:       api.acme.example", "paths:       /v1", "methods:     GET", "injection:", "base url env: ACME_BASE_URL", "/sdk/acme/v1/<path>  -> api.acme.example", "created:"} {
		assert.Contains(t, out, want)
	}
	assert.NotContains(t, out, secretTestValue)

	out, _, err = caRun(t, nil, "connection", "show", "acme", "--json")
	require.NoError(t, err)
	assert.Contains(t, out, `"hosts"`)
	assert.NotContains(t, out, secretTestValue)

	_, _, err = caRun(t, strings.NewReader("n\n"), "connection", "remove", "acme")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "aborted")
	assert.True(t, valueExists(t, f, customsecret.ValuePath("acme")), "a declined removal keeps the value")

	out, errOut, err = caRun(t, nil, "connection", "remove", "acme", "--force")
	require.NoError(t, err, errOut)
	assert.Contains(t, out, "secret removed: acme")
	assert.False(t, valueExists(t, f, customsecret.ValuePath("acme")))
	_, err = customsecret.Find(paths.CustomSecrets(llmcontext.DefaultLookup), "acme")
	assert.Error(t, err)
}

func TestConnectionRemoveACustomSecretIsHumanOnly(t *testing.T) {
	f := secretFixture(t)
	_, errOut, err := caRun(t, caStdinFile(t, secretTestValue), secretAddArgs("--value-stdin")...)
	require.NoError(t, err, errOut)
	caSetLLMSession(t)
	_, _, err = caRun(t, nil, "connection", "remove", "acme", "--force")
	assertSecurityBlock(t, err)
	assert.True(t, valueExists(t, f, customsecret.ValuePath("acme")))
}
