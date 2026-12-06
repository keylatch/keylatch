//go:build linux

package cli

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestReadPassphraseFromATerminalIsMasked(t *testing.T) {
	ctl := ccPTY(t)
	stderr := ccCaptureStderr(t)
	go func() {
		time.Sleep(50 * time.Millisecond)
		_, _ = ctl.Write([]byte("typed secret\r\n"))
	}()

	pass, err := readPassphrase()
	require.NoError(t, err)
	assert.Equal(t, "typed secret", string(pass))
	assert.Contains(t, stderr(), "Passphrase: ")
}
