//go:build !experimental

package cli

import (
	"bytes"
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keylatch/keylatch/internal/backend"
)

// A release build refuses a backend it does not contain before it asks for a
// credential, and names it.
func TestBackendsNotInThisReleaseAreRefusedBeforeAnyPrompt(t *testing.T) {
	for _, tc := range []struct {
		args []string
		name string
	}{
		{[]string{"setup", "vault", "gcpsm"}, "gcp-sm"},
		{[]string{"setup", "vault", "azure-kv"}, "azure-kv"},
		{[]string{"login", "doppler"}, "doppler"},
	} {
		var cmd = newBackendLoginCmd()
		if tc.args[0] == "setup" {
			cmd = newSetupVaultCmd()
		}
		cmd.SetOut(&bytes.Buffer{})
		cmd.SetErr(&bytes.Buffer{})
		if tc.args[0] == "setup" {
			cmd.SetArgs(tc.args[2:])
		} else {
			cmd.SetArgs(tc.args[1:])
		}
		err := cmd.Execute()
		require.Error(t, err, tc.args)
		assert.True(t, errors.Is(err, backend.ErrUnsupportedBackend), "%v: %v", tc.args, err)
		assert.Contains(t, err.Error(), `"`+tc.name+`"`)
		assert.Contains(t, err.Error(), "not in this release")
	}
}

func TestHelpOffersOnlyBackendsThisBuildContains(t *testing.T) {
	ids := offeredRemoteBackendIDs()
	assert.Contains(t, ids, "vault")
	for _, hidden := range []string{"gcpsm", "azurekv", "doppler", "infisical", "opconnect", "bws"} {
		assert.NotContains(t, ids, hidden)
	}
}
