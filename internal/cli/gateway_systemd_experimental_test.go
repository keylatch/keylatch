//go:build experimental

package cli

import (
	"testing"

	"github.com/keylatch/keylatch/internal/backend"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestGatewaySystemdPrint_CarriesTheUnsupportedBackendOptIn(t *testing.T) {
	_, binary := systemdTestEnv(t)
	installFakeUserManager(t)

	t.Setenv(backend.AllowUnsupportedEnv, "gcp-sm,keychain")
	out, err := runSystemd(t, "print", "--binary", binary)
	require.NoError(t, err)
	assert.Contains(t, out, "Environment="+backend.AllowUnsupportedEnv+"=gcp-sm\n")

	t.Setenv(backend.AllowUnsupportedEnv, "")
	out, err = runSystemd(t, "print", "--binary", binary)
	require.NoError(t, err)
	assert.NotContains(t, out, backend.AllowUnsupportedEnv)
}
