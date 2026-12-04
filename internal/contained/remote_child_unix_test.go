//go:build darwin || linux

package contained

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A signal reaches the helper as a control frame, and a run has no terminal
// unless it was started with one.
func TestRemoteChildSendsSignalsAndHasNoTerminalByDefault(t *testing.T) {
	broker, helperEnd := unixPair(t)
	c := &remoteChild{conn: broker, streams: &streamSet{}, done: make(chan struct{})}
	require.NoError(t, c.Signal(15))
	_ = helperEnd.SetReadDeadline(time.Now().Add(5 * time.Second))
	var ctl helperControl
	require.NoError(t, readFrame(helperEnd, &ctl, maxFrame))
	assert.Equal(t, 15, ctl.Signal)
	assert.ErrorContains(t, c.Resize(24, 80), "no terminal")
}
