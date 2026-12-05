package doctor

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/keylatch/keylatch/internal/config"
)

func TestChecksFailForARemovedBackend(t *testing.T) {
	_, lookup := mxDoctorEnv(t, nil)
	for _, name := range []string{"keeper", "lastpass", "proton-pass"} {
		mxWriteConfig(t, lookup, func(c *config.Config) { c.Backend = name })

		st := checkBackendSelected(lookup)(context.Background())
		assert.False(t, st.OK, name)
		assert.Contains(t, st.Detail, "was removed", name)
		assert.Contains(t, st.Detail, `"`+name+`"`, name)
		assert.Contains(t, st.Fix, "bw", name)

		st = checkBackendTier(lookup)(context.Background())
		assert.False(t, st.OK, name)
		assert.Contains(t, st.Detail, "was removed", name)
		assert.Contains(t, st.Fix, "Move to bw or op", name)
	}
}
