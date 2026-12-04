//go:build darwin || linux

package contained

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The request the launcher is given carries the plan and no value.
func TestTheLauncherIsNeverGivenAValue(t *testing.T) {
	spec := Spec{Argv: []string{"true"}, Scan: scanPlan(t)}
	body, err := json.Marshal(helperRequest{V: helperVersion, Op: opStart, Spec: &spec})
	require.NoError(t, err)
	assert.NotContains(t, string(body), scanSecret)
	assert.Contains(t, string(body), `"scan"`)
}
