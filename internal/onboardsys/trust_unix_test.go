//go:build !windows

package onboardsys

import (
	"bytes"
	"context"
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
	// macOS keeps temporary folders behind /var, a link to /private/var; the
	// program is checked by its resolved path, so the walk must stop at the
	// resolved folder.
	dir, err := filepath.EvalSymlinks(t.TempDir())
	require.NoError(t, err)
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

func TestTrustedProgram_RefusesWhatIsNotARegularFile(t *testing.T) {
	dir, err := filepath.EvalSymlinks(t.TempDir())
	require.NoError(t, err)
	me := uint32(os.Geteuid()) //nolint:gosec // a user id
	mine := func(uid uint32) bool { return uid == me }

	_, _, ok := trustedProgram(filepath.Join(dir, "missing"), mine, dir)
	assert.False(t, ok, "a missing program")
	_, _, ok = trustedProgram(dir, mine, dir)
	assert.False(t, ok, "a folder")

	_, _, ok = TrustedProgram(filepath.Join(dir, "missing"))
	assert.False(t, ok)
}

func TestFixedProgramAndSystemTools(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "tool")
	require.NoError(t, os.WriteFile(file, []byte("x"), 0o600))
	assert.Equal(t, file, fixedProgram(filepath.Join(dir, "nothing"), file), "the first candidate that exists")
	assert.Equal(t, "", fixedProgram(dir, filepath.Join(dir, "nothing")), "a folder is not a program")

	assert.Equal(t, "", SystemPowerShell(), "no PowerShell outside Windows")
	assert.NotEmpty(t, SystemDirectory())
	assert.Equal(t, []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin"}, ElevatedEnv("/x/keylatch"))
}

func TestDefaultRunCLI_CapturesOnlyTheLimitedStart(t *testing.T) {
	var buf bytes.Buffer
	require.NoError(t, defaultRunCLI(context.Background(), "/bin/echo", []string{"0123456789"}, &limitWriter{w: &buf, left: 4}))
	assert.Equal(t, "0123", buf.String())
	assert.Error(t, defaultRunCLI(context.Background(), filepath.Join(t.TempDir(), "missing"), nil, &limitWriter{w: &buf, left: 4}))
}
