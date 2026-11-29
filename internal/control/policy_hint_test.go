package control

import (
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/keylatch/keylatch/internal/policy/connpolicy"
	"github.com/keylatch/keylatch/internal/policy/enforce"
)

func TestDenialHint(t *testing.T) {
	caller := enforce.Decision{Cause: connpolicy.CauseCaller}
	tier := enforce.Decision{Cause: connpolicy.CauseTier}
	other := enforce.Decision{}

	assert.Contains(t, denialHint(caller, KindHost, "npm", TierPlaceholder), "keylatch policy allow npm --as host --tier D3")
	assert.Contains(t, denialHint(tier, KindHost, "npm", TierPlaceholder), "keylatch policy allow npm --as host --tier D3")
	assert.Empty(t, denialHint(other, KindHost, "npm", TierPlaceholder), "no hint for a denial a policy change does not lift")

	agent := denialHint(caller, KindAgent, "npm", TierPlaceholder)
	assert.Contains(t, agent, "keylatch policy check npm --as agent")
	assert.NotContains(t, agent, "keylatch policy allow", "an agent is never pointed at the command that widens its access")
	assert.Empty(t, denialHint(caller, KindHuman, "npm", TierPlaceholder))
}
