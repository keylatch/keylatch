package cli

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keylatch/keylatch/internal/crypto/envelope"
	"github.com/keylatch/keylatch/internal/exitcode"
	"github.com/keylatch/keylatch/internal/presence/presencetest"
)

func customAddArgs(name string, extra ...string) []string {
	return append([]string{"connection", "add", name, "--provider", "custom", "--host", "api.billing.example", "--slot", "header:Authorization:Bearer", "--env", "BILLING_API_KEY"}, extra...)
}

const customTestValue = "billing-value-0123456789abcdef0123456789\n"

func TestConnectionAddProviderCustomCreatesABindingAfterApproval(t *testing.T) {
	caNewVault(t, envelope.XChaCha20Poly1305)
	seen := presencetest.Record(t)

	out, errOut, err := caRun(t, strings.NewReader(customTestValue), customAddArgs("billing", "-f", "api_key=@-")...)
	require.NoError(t, err, errOut)
	assert.Contains(t, out, "billing — custom binding created (hosts: api.billing.example)")
	require.Len(t, *seen, 1, "creating a binding is approved once")
	assert.Contains(t, (*seen)[0], "billing")
	assert.Contains(t, (*seen)[0], "api.billing.example")
}

func TestConnectionAddProviderCustomReadsTheValueFromStdinField(t *testing.T) {
	caNewVault(t, envelope.XChaCha20Poly1305)
	presencetest.Approve(t)
	out, errOut, err := caRun(t, strings.NewReader(customTestValue), customAddArgs("billing", "--stdin-field", "api_key")...)
	require.NoError(t, err, errOut)
	assert.Contains(t, out, "custom binding created")
}

func TestConnectionAddProviderCustomRefusesUnsafeFieldInput(t *testing.T) {
	caNewVault(t, envelope.XChaCha20Poly1305)
	presencetest.Approve(t)
	for name, c := range map[string]struct {
		field string
		code  int
		want  string
	}{
		"no equals sign":       {"api_key", exitcode.UserError, `invalid --field format "api_key"; expected name=value`},
		"no field name":        {"=value", exitcode.UserError, "invalid --field format"},
		"a secret in argv":     {"api_key=sk-ant-0123456789abcdefghijklmnop", exitcode.InsecureArgv, "contains a sensitive value"},
		"prompt without a tty": {"api_key=@prompt", exitcode.UserError, "requires a TTY for @prompt"},
	} {
		_, _, err := caRun(t, nil, customAddArgs("billing", "-f", c.field)...)
		require.Error(t, err, name)
		assert.Contains(t, err.Error(), c.want, name)
		assert.Equal(t, c.code, caExitCode(err), name)
		assert.NotContains(t, err.Error(), "0123456789abcdefghijklmnop", name)
	}
}

func TestConnectionAddProviderCustomStoresAReferenceOnly(t *testing.T) {
	caNewVault(t, envelope.XChaCha20Poly1305)
	presencetest.Approve(t)
	out, errOut, err := caRun(t, nil, customAddArgs("billing", "--provider-ref", "api_key=op://Dev/billing/credential")...)
	require.NoError(t, err, errOut)
	assert.Contains(t, out, "custom binding created")

	_, _, err = caRun(t, nil, customAddArgs("billing2", "--provider-ref", "api_key=ftp://nowhere/x")...)
	require.Error(t, err)
	assert.Equal(t, exitcode.UserError, caExitCode(err))
}

func TestConnectionAddProviderCustomIsRefusedForAnAgent(t *testing.T) {
	caNewVault(t, envelope.XChaCha20Poly1305)
	presencetest.Approve(t)
	caSetLLMSession(t)
	_, _, err := caRun(t, strings.NewReader(customTestValue), customAddArgs("billing", "-f", "api_key=@-")...)
	require.Error(t, err)
	assert.Equal(t, exitcode.SecurityBlock, caExitCode(err))
}

func TestConnectionAddProviderCustomNeedsApproval(t *testing.T) {
	caNewVault(t, envelope.XChaCha20Poly1305)
	presencetest.NoTerminal(t)
	_, _, err := caRun(t, strings.NewReader(customTestValue), customAddArgs("billing", "-f", "api_key=@-")...)
	assertSecurityBlock(t, err)
}
