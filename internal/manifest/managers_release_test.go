//go:build !experimental

package manifest_test

import (
	"testing"

	"github.com/keylatch/keylatch/internal/manifest"
	"github.com/stretchr/testify/assert"
)

// hiddenManagers are the backends only an experimental build contains.
var hiddenManagers = []string{"gcp-sm", "azure-kv", "doppler", "infisical", "op-connect", "bws"}

var communityManagers []string

// A release build does not track the hidden backends at all, so none can be
// enabled or opted into.
func TestCurrent_ReleaseBuildHasNoHiddenManagers(t *testing.T) {
	m := manifest.Current()
	for _, id := range hiddenManagers {
		_, tracked := m.Lookup(id)
		assert.False(t, tracked, "%q must not be in the release manifest", id)
		assert.False(t, m.OptInAllowed(id), id)
	}
}
