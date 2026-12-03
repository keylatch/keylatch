//go:build !windows

package contained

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

	assert.NoError(t, VerifyRootOwned(prog, root, me))
	assert.ErrorContains(t, VerifyRootOwned(prog, root, me+1), "not owned by root", "an owner that is not root")
	assert.ErrorContains(t, VerifyRootOwned(filepath.Join(dir, "missing"), root, me), "install the Keylatch package")
	assert.ErrorContains(t, VerifyRootOwned(dir, root, me), "not a regular file")

	require.NoError(t, os.Chmod(dir, 0o775))
	assert.ErrorContains(t, VerifyRootOwned(prog, root, me), "written by its group or by others", "a directory on the way a group can write")
	require.NoError(t, os.Chmod(dir, 0o755))
	require.NoError(t, os.Chmod(prog, 0o757))
	assert.ErrorContains(t, VerifyRootOwned(prog, root, me), "written by its group or by others", "a program others can write")
}
