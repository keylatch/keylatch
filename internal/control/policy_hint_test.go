package control

import (
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/keylatch/keylatch/internal/policy/connpolicy"
	"github.com/keylatch/keylatch/internal/policy/enforce"
	"github.com/keylatch/keylatch/internal/runtime"
)

func TestDenialHint(t *testing.T) {
	caller := enforce.Decision{Cause: connpolicy.CauseCaller}
	runtimeDenied := enforce.Decision{Cause: connpolicy.CauseRuntime}
	other := enforce.Decision{}

	assert.Contains(t, denialHint(caller, KindHost, "npm", runtime.RuntimePlaceholder), "keylatch policy allow npm --as host --runtime placeholder")
	assert.Contains(t, denialHint(runtimeDenied, KindHost, "npm", runtime.RuntimePlaceholder), "keylatch policy allow npm --as host --runtime placeholder")
	assert.Empty(t, denialHint(other, KindHost, "npm", runtime.RuntimePlaceholder), "no hint for a denial a policy change does not lift")

	agent := denialHint(caller, KindAgent, "npm", runtime.RuntimePlaceholder)
	assert.Contains(t, agent, "keylatch policy check npm --as agent")
	assert.NotContains(t, agent, "keylatch policy allow", "an agent is never pointed at the command that widens its access")
	assert.Empty(t, denialHint(caller, KindHuman, "npm", runtime.RuntimePlaceholder))
}
