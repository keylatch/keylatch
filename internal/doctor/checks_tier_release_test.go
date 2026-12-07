//go:build !experimental

package doctor

import (
	"context"
	"testing"

	"github.com/keylatch/keylatch/internal/config"
	"github.com/stretchr/testify/assert"
)

func TestCheckBackendTier_BackendNotInThisRelease(t *testing.T) {
	_, lookup := mxDoctorEnv(t, nil)
	mxWriteConfig(t, lookup, func(c *config.Config) { c.Backend = "doppler" })

	st := checkBackendTier(lookup)(context.Background())
	assert.False(t, st.OK)
	assert.Contains(t, st.Detail, `"doppler"`)
	assert.Contains(t, st.Detail, "not in this release")
	assert.Contains(t, st.Fix, "bw or op")
}
