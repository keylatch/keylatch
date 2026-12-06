//go:build !windows

package cli

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestChownNoFollowRefusesALinkAHardLinkAndAPipe(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "f")
	require.NoError(t, os.WriteFile(file, nil, 0o600))
	me, gid := os.Getuid(), os.Getgid()

	require.NoError(t, chownNoFollow(file, me, gid))
	require.NoError(t, chownNoFollow(dir, me, gid), "a directory is given through its descriptor")
	require.Error(t, chownNoFollow(filepath.Join(dir, "missing"), me, gid))

	link := filepath.Join(dir, "l")
	if err := os.Symlink(file, link); err == nil {
		require.Error(t, chownNoFollow(link, me, gid), "a symbolic link is not followed")
	}

	hard := filepath.Join(dir, "h")
	require.NoError(t, os.Link(file, hard))
	for _, p := range []string{file, hard} {
		err := chownNoFollow(p, me, gid)
		require.Error(t, err, p)
		assert.Contains(t, err.Error(), "hard link")
	}
	require.NoError(t, os.Remove(hard))

	fifo := filepath.Join(dir, "p")
	require.NoError(t, syscall.Mkfifo(fifo, 0o600))
	err := chownNoFollow(fifo, me, gid)
	require.Error(t, err, "a pipe is neither opened for long nor given")
	assert.Contains(t, err.Error(), "not a regular file")

	// A file that belongs to neither root nor the account it is given to.
	if me != 0 {
		require.Error(t, chownNoFollow(file, me+1, gid))
	}
}
