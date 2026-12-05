//go:build !windows

package onboardsys

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestTrustedExecutable(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("a root-owned test directory is trusted")
	}
	own := filepath.Join(t.TempDir(), "keylatch")
	require.NoError(t, os.WriteFile(own, []byte("#!/bin/sh\n"), 0o755)) //nolint:gosec // an executable test file
	_, ok := trustedExecutable(own)
	assert.False(t, ok, "a program in the user's own directory is not trusted")

	_, ok = trustedExecutable(filepath.Join(t.TempDir(), "missing"))
	assert.False(t, ok)
}

func TestOnlyAdminWrites(t *testing.T) {
	assert.True(t, onlyAdminWrites(0o755, 0))
	assert.False(t, onlyAdminWrites(0o775, 0), "group writable")
	assert.False(t, onlyAdminWrites(0o757, 0), "world writable")
	assert.Equal(t, runtime.GOOS == "darwin", onlyAdminWrites(0o775, macAdminGroup), "the macOS admin group may own application directories")
}
