//go:build experimental

package cli

import (
	"testing"

	"github.com/keylatch/keylatch/internal/backend"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestGatewayLaunchd_CarriesTheUnsupportedBackendOptIn(t *testing.T) {
	home, binary := systemdTestEnv(t)
	f := gatewayServiceFlags{binary: binary}

	t.Setenv(backend.AllowUnsupportedEnv, "gcp-sm")
	spec, err := f.launchdSpec(home)
	require.NoError(t, err)
	assert.Contains(t, spec.render(), "<key>EnvironmentVariables</key><dict><key>"+backend.AllowUnsupportedEnv+"</key><string>gcp-sm</string></dict>")

	t.Setenv(backend.AllowUnsupportedEnv, "")
	spec, err = f.launchdSpec(home)
	require.NoError(t, err)
	assert.NotContains(t, spec.render(), "EnvironmentVariables")
}
