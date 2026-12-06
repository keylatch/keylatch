package main

import (
	"bytes"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keylatch/keylatch/internal/version"
)

// 'keylatch broker upgrade' asks the installed program what version it is.
func TestVersionFlagPrintsTheVersion(t *testing.T) {
	prev := version.Version
	version.Version = "9.8.7"
	t.Cleanup(func() { version.Version = prev })
	cmd := newRootCmd()
	var out bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetArgs([]string{"--version"})
	require.NoError(t, cmd.Execute())
	assert.Contains(t, out.String(), "9.8.7")
}
