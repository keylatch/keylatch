//go:build !windows

package brokerd

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestVerifyRootOwnedWantsTheProgramAndItsDirectoriesClosedToWriters(t *testing.T) {
	root, err := filepath.EvalSymlinks(t.TempDir())
	require.NoError(t, err)
	dir := filepath.Join(root, "libexec")
	require.NoError(t, os.Mkdir(dir, 0o755))
	require.NoError(t, os.Chmod(root, 0o755))
	prog := filepath.Join(dir, "keylatch")
	require.NoError(t, os.WriteFile(prog, []byte("x"), 0o755))
	me := uint32(os.Getuid()) //nolint:gosec // G115: a uid fits

	assert.NoError(t, verifyRootOwned(prog, root, me))
	assert.ErrorContains(t, verifyRootOwned(prog, root, me+1), "not owned by root", "an owner that is not root")
	assert.ErrorContains(t, verifyRootOwned(filepath.Join(dir, "missing"), root, me), "install the Keylatch package")
	assert.ErrorContains(t, verifyRootOwned(dir, root, me), "not a regular file")

	require.NoError(t, os.Chmod(dir, 0o775))
	assert.ErrorContains(t, verifyRootOwned(prog, root, me), "written by its group or by others", "a directory on the way a group can write")
	require.NoError(t, os.Chmod(dir, 0o755))
	require.NoError(t, os.Chmod(prog, 0o757))
	assert.ErrorContains(t, verifyRootOwned(prog, root, me), "written by its group or by others", "a program others can write")
}
