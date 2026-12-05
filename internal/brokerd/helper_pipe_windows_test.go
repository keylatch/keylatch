package brokerd

import (
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/keylatch/keylatch/internal/contained"
)

// The sandbox helper takes a caller only from the server end of the broker's
// own pipe, so it must name the pipe the broker listens on.
func TestSandboxHelperNamesTheBrokersPipe(t *testing.T) {
	assert.Equal(t, DefaultSocket, `\\.\pipe\`+contained.BrokerPipeName)
}
