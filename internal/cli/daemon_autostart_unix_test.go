//go:build unix

package cli

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// layout makes dir/keylatch and dir/keylatchd with the given modes.
func layout(t *testing.T, fileMode, dirMode os.FileMode) (dir, self string) {
	t.Helper()
	dir = filepath.Join(t.TempDir(), "bin")
	require.NoError(t, os.Mkdir(dir, 0o700))
	self = filepath.Join(dir, "keylatch")
	require.NoError(t, os.WriteFile(self, []byte("#!/bin/sh\n"), 0o700))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "keylatchd"), []byte("#!/bin/sh\n"), 0o700))
	require.NoError(t, os.Chmod(filepath.Join(dir, "keylatchd"), fileMode))
	require.NoError(t, os.Chmod(dir, dirMode))
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
	return dir, self
}

func TestTrustedKeylatchdAcceptsAPrivateSibling(t *testing.T) {
	dir, self := layout(t, 0o755, 0o755)
	real, err := filepath.EvalSymlinks(dir)
	require.NoError(t, err)
	got, err := trustedKeylatchdFor(self, os.Getuid())
	require.NoError(t, err)
	assert.Equal(t, filepath.Join(real, "keylatchd"), got)
}

func TestTrustedKeylatchdRefusals(t *testing.T) {
	t.Run("no keylatchd beside keylatch", func(t *testing.T) {
		dir, self := layout(t, 0o755, 0o755)
		require.NoError(t, os.Remove(filepath.Join(dir, "keylatchd")))
		_, err := trustedKeylatchdFor(self, os.Getuid())
		assert.Error(t, err)
	})
	t.Run("keylatchd is a directory", func(t *testing.T) {
		dir, self := layout(t, 0o755, 0o755)
		require.NoError(t, os.Remove(filepath.Join(dir, "keylatchd")))
		require.NoError(t, os.Mkdir(filepath.Join(dir, "keylatchd"), 0o755))
		_, err := trustedKeylatchdFor(self, os.Getuid())
		assert.ErrorContains(t, err, "not a regular file")
	})
	t.Run("keylatchd is writable by its group", func(t *testing.T) {
		_, self := layout(t, 0o775, 0o755)
		_, err := trustedKeylatchdFor(self, os.Getuid())
		assert.ErrorContains(t, err, "written by its group or by others")
	})
	t.Run("keylatchd is writable by others", func(t *testing.T) {
		_, self := layout(t, 0o757, 0o755)
		_, err := trustedKeylatchdFor(self, os.Getuid())
		assert.ErrorContains(t, err, "written by its group or by others")
	})
	t.Run("the directory is writable by its group", func(t *testing.T) {
		_, self := layout(t, 0o755, 0o775)
		_, err := trustedKeylatchdFor(self, os.Getuid())
		assert.ErrorContains(t, err, "written by its group or by others")
	})
	t.Run("the directory is writable by others", func(t *testing.T) {
		_, self := layout(t, 0o755, 0o777)
		_, err := trustedKeylatchdFor(self, os.Getuid())
		assert.ErrorContains(t, err, "written by its group or by others")
	})
	t.Run("another user owns them", func(t *testing.T) {
		_, self := layout(t, 0o755, 0o755)
		// Neither this user's id nor root's.
		_, err := trustedKeylatchdFor(self, os.Getuid()+1)
		if os.Getuid() == 0 {
			t.Skip("root owns everything it creates")
		}
		assert.ErrorContains(t, err, "belongs to another user")
	})
	t.Run("a link that leaves the directory", func(t *testing.T) {
		dir, self := layout(t, 0o755, 0o755)
		elsewhere := filepath.Join(t.TempDir(), "keylatchd")
		require.NoError(t, os.WriteFile(elsewhere, []byte("#!/bin/sh\n"), 0o755))
		require.NoError(t, os.Remove(filepath.Join(dir, "keylatchd")))
		require.NoError(t, os.Symlink(elsewhere, filepath.Join(dir, "keylatchd")))
		_, err := trustedKeylatchdFor(self, os.Getuid())
		assert.ErrorContains(t, err, "outside the directory")
	})
	t.Run("keylatch itself is a link to another directory", func(t *testing.T) {
		_, real := layout(t, 0o755, 0o755)
		// A link in a directory with a keylatchd of its own: the real keylatch's directory counts.
		linkDir := t.TempDir()
		require.NoError(t, os.WriteFile(filepath.Join(linkDir, "keylatchd"), []byte("#!/bin/sh\n"), 0o755))
		link := filepath.Join(linkDir, "keylatch")
		require.NoError(t, os.Symlink(real, link))
		got, err := trustedKeylatchdFor(link, os.Getuid())
		require.NoError(t, err)
		assert.Equal(t, filepath.Dir(mustReal(t, real)), filepath.Dir(got), "the keylatchd beside the real keylatch, not the link")
	})
}

func mustReal(t *testing.T, p string) string {
	t.Helper()
	r, err := filepath.EvalSymlinks(p)
	require.NoError(t, err)
	return r
}
