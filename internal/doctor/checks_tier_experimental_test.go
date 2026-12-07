//go:build experimental

package doctor

import (
	"context"
	"testing"

	"github.com/keylatch/keylatch/internal/backend"
	"github.com/keylatch/keylatch/internal/config"
	"github.com/stretchr/testify/assert"
)

func TestCheckBackendTier_UnsupportedNeedsOptIn(t *testing.T) {
	_, lookup := mxDoctorEnv(t, nil)
	mxWriteConfig(t, lookup, func(c *config.Config) { c.Backend = "doppler" })

	t.Setenv(backend.AllowUnsupportedEnv, "")
	st := checkBackendTier(lookup)(context.Background())
	assert.False(t, st.OK)
	assert.Contains(t, st.Fix, backend.AllowUnsupportedEnv+"=doppler")
	assert.Contains(t, st.Fix, "bw or op")

	t.Setenv(backend.AllowUnsupportedEnv, "doppler")
	st = checkBackendTier(lookup)(context.Background())
	assert.True(t, st.OK)
	assert.True(t, st.Warn)
}
