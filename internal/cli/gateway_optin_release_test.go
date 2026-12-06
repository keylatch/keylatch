//go:build !experimental

package cli

import (
	"testing"

	"github.com/keylatch/keylatch/internal/backend"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A release build opens no backend through the opt-in, so a service definition
// never carries it.
func TestGatewayService_DoesNotCarryTheUnsupportedBackendOptIn(t *testing.T) {
	home, binary := systemdTestEnv(t)
	f := gatewayServiceFlags{binary: binary}

	t.Setenv(backend.AllowUnsupportedEnv, "gcp-sm,keychain")
	spec, err := f.launchdSpec(home)
	require.NoError(t, err)
	assert.NotContains(t, spec.render(), backend.AllowUnsupportedEnv)
}
