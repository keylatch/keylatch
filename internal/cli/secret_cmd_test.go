package cli

import (
	"context"
	"os"
	"testing"

	"github.com/keylatch/keylatch/internal/audit"
	"github.com/keylatch/keylatch/internal/crypto/envelope"
	"github.com/keylatch/keylatch/internal/customsecret"
	"github.com/keylatch/keylatch/internal/llmcontext"
	"github.com/keylatch/keylatch/internal/paths"
	"github.com/keylatch/keylatch/internal/vault"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const secretTestValue = "acme-live-0123456789abcdef"

// storedValue reads the value back through the vault layer the gateway uses.
func storedValue(t *testing.T, f *caFixture, name string) ([]byte, error) {
	t.Helper()
	ctx := audit.WithEmitter(context.Background(), discardAudit{})
	return vault.Get(ctx, customsecret.ValuePath(name), f.cfg, f.env)
}

// secretFixture is an isolated install whose owner has an approver passphrase
// and a terminal, so a human `secret add` takes effect at once.
func secretFixture(t *testing.T) *caFixture {
	t.Helper()
	f := caNewVault(t, envelope.XChaCha20Poly1305)
	secretApprover(t, f)
	return f
}

func secretAddArgs(extra ...string) []string {
	return append([]string{"connection", "add", "acme", "--custom", "--host", "api.acme.example", "--path", "/v1",
		"--method", "get", "--header", "Authorization: Bearer {value}"}, extra...)
}

func TestSecretAddWithReferenceStoresTheReferenceOnly(t *testing.T) {
	f := secretFixture(t)
	const ref = "op://Private/acme/key"

	out, errOut, err := caRun(t, nil, "connection", "add", "acme", "--custom", "--ref", ref, "--host", "api.acme.example", "--query", "api_key")
	require.NoError(t, err, errOut)
	assert.Contains(t, out, "op reference")

	got, err := storedValue(t, f, "acme")
	require.NoError(t, err)
	assert.Equal(t, ref, string(got))

	s, err := customsecret.Find(paths.CustomSecrets(llmcontext.DefaultLookup), "acme")
	require.NoError(t, err)
	assert.Equal(t, "op", s.RefScheme)
	assert.Equal(t, []string{"/"}, s.Paths)
}

func TestSecretAddRejectsBadInput(t *testing.T) {
	_ = secretFixture(t)
	file := paths.CustomSecrets(llmcontext.DefaultLookup)

	cases := []struct {
		name string
		args []string
	}{
		{"neither value nor ref", secretAddArgs()},
		{"both value and ref", secretAddArgs("--value-stdin", "--ref", "op://v/i/f")},
		{"no injection rule", []string{"connection", "add", "acme", "--custom", "--value-stdin", "--host", "api.acme.example"}},
		{"two injection rules", []string{"connection", "add", "acme", "--custom", "--value-stdin", "--host", "api.acme.example", "--query", "k", "--basic", "u"}},
		{"no host", []string{"connection", "add", "acme", "--custom", "--value-stdin", "--query", "k"}},
		{"ip host", []string{"connection", "add", "acme", "--custom", "--value-stdin", "--host", "127.0.0.1", "--query", "k"}},
		{"private suffix host", []string{"connection", "add", "acme", "--custom", "--value-stdin", "--host", "db.internal", "--query", "k"}},
		{"ip as second host", []string{"connection", "add", "acme", "--custom", "--value-stdin", "--host", "api.acme.example", "--host", "10.0.0.1", "--query", "k"}},
		{"wildcard host", []string{"connection", "add", "acme", "--custom", "--value-stdin", "--host", "*.co.uk", "--query", "k"}},
		{"wildcard under a real domain", []string{"connection", "add", "acme", "--custom", "--value-stdin", "--host", "*.acme.example", "--query", "k"}},
		{"bad name", []string{"connection", "add", "Acme_Prod", "--custom", "--value-stdin", "--host", "api.acme.example", "--query", "k"}},
		{"name of a provider template", []string{"connection", "add", "openrouter", "--custom", "--value-stdin", "--host", "api.acme.example", "--query", "k"}},
		{"header without placeholder", []string{"connection", "add", "acme", "--custom", "--value-stdin", "--host", "api.acme.example", "--header", "Authorization: Bearer abc"}},
		{"bad base url env", secretAddArgs("--value-stdin", "--base-url-env", "PATH")},
	}
	for _, tc := range cases {
		_, errOut, err := caRun(t, caStdinFile(t, secretTestValue), tc.args...)
		require.Error(t, err, tc.name)
		assert.NotContains(t, err.Error()+errOut, secretTestValue, tc.name)
	}
	_, statErr := os.Stat(file)
	assert.True(t, os.IsNotExist(statErr), "a rejected add leaves no metadata")
}

func TestSecretAddNeverEchoesAValuePassedAsRef(t *testing.T) {
	_ = secretFixture(t)
	_, errOut, err := caRun(t, nil, "connection", "add", "acme", "--custom", "--ref", secretTestValue, "--host", "api.acme.example", "--query", "k")
	require.Error(t, err)
	assert.NotContains(t, err.Error()+errOut, secretTestValue)
}
