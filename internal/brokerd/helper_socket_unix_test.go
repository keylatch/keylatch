//go:build darwin || linux

package brokerd

import (
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/keylatch/keylatch/internal/contained"
)

// The sandbox helper takes a caller only from a connection accepted on the
// broker's own socket, so it must name the socket the broker listens on.
func TestSandboxHelperNamesTheBrokersSocket(t *testing.T) {
	assert.Equal(t, DefaultSocket, contained.BrokerSocket)
}
