package contained

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestConnectTarget(t *testing.T) {
	got, ok := connectTarget("CONNECT api.stripe.com:443 HTTP/1.1\r\n")
	assert.True(t, ok)
	assert.Equal(t, "api.stripe.com:443", got)
	for _, line := range []string{"GET http://api.stripe.com/ HTTP/1.1", "CONNECT", "", "connect a:1 HTTP/1.1"} {
		_, ok := connectTarget(line)
		assert.False(t, ok, line)
	}
}
