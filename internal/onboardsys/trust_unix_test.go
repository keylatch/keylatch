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
	_, ok := TrustedExecutable(own)
	assert.False(t, ok, "a program in the user's own directory is not trusted")

	_, ok = TrustedExecutable(filepath.Join(t.TempDir(), "missing"))
	assert.False(t, ok)
}

func TestOnlyAdminWrites(t *testing.T) {
	assert.True(t, onlyAdminWrites(0o755, 0))
	assert.False(t, onlyAdminWrites(0o775, 0), "group writable")
	assert.False(t, onlyAdminWrites(0o757, 0), "world writable")
	assert.Equal(t, runtime.GOOS == "darwin", onlyAdminWrites(0o775, macAdminGroup), "the macOS admin group may own application directories")
}

func TestTrustedProgram_PinsTheFileThatPassed(t *testing.T) {
	dir := t.TempDir()
	me := uint32(os.Geteuid()) //nolint:gosec // a user id
	mine := func(uid uint32) bool { return uid == me }
	prog := filepath.Join(dir, "keylatch")
	require.NoError(t, os.WriteFile(prog, []byte("program"), 0o755)) //nolint:gosec // an executable test file

	path, digest, ok := trustedProgram(prog, mine, dir)
	require.True(t, ok)
	assert.Equal(t, prog, filepath.Join(filepath.Dir(path), filepath.Base(path)))
	assert.Len(t, digest, 64)

	require.NoError(t, os.Chmod(prog, 0o775)) //nolint:gosec // a group-writable file must be refused
	_, _, ok = trustedProgram(prog, mine, dir)
	assert.False(t, ok, "a file the group can write is refused")
	require.NoError(t, os.Chmod(prog, 0o755)) //nolint:gosec // restore

	_, _, ok = trustedProgram(prog, func(uint32) bool { return false }, dir)
	assert.False(t, ok, "a file the administrator does not own is refused")
}
