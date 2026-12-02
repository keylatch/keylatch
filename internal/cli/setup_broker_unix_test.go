//go:build !windows

package cli

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// ownedByTester stands in for root: the test cannot make files root's, so the
// owner of the fixtures counts as the administrator.
func ownedByTester(uid uint32) bool { return int(uid) == os.Getuid() }

// trustedTree makes root/a/b/keylatch. The directories above root belong to
// the machine, so the checks stop at root.
func trustedTree(t *testing.T) (root, exe string) {
	t.Helper()
	root, err := filepath.EvalSymlinks(t.TempDir())
	require.NoError(t, err)
	b := filepath.Join(root, "a", "b")
	require.NoError(t, os.MkdirAll(b, 0o755))
	exe = filepath.Join(b, "keylatch")
	require.NoError(t, os.WriteFile(exe, []byte("x"), 0o755))
	return root, exe
}

func TestSetupBroker_TrustedChainAcceptsAClosedTree(t *testing.T) {
	root, exe := trustedTree(t)

	got, ok := trustedChain(exe, ownedByTester, root)

	assert.True(t, ok)
	assert.Equal(t, exe, got)
}

func TestSetupBroker_TrustedChainReturnsTheResolvedPathOfALink(t *testing.T) {
	root, exe := trustedTree(t)
	link := filepath.Join(root, "link")
	require.NoError(t, os.Symlink(exe, link))

	got, ok := trustedChain(link, ownedByTester, root)

	assert.True(t, ok)
	assert.Equal(t, exe, got, "the file that is run is the one that was checked, not the link")
}

func TestSetupBroker_TrustedChainRefusesAWritableAncestor(t *testing.T) {
	for name, mode := range map[string]os.FileMode{"group": 0o775, "other": 0o757} {
		for _, dir := range []string{"", "a"} {
			t.Run(name+" "+dir, func(t *testing.T) {
				root, exe := trustedTree(t)
				target := filepath.Join(root, dir)
				require.NoError(t, os.Chmod(target, mode))
				t.Cleanup(func() { _ = os.Chmod(target, 0o755) })

				_, ok := trustedChain(exe, ownedByTester, root)

				assert.False(t, ok, "a directory above the parent that others can write to lets them swap the tree")
			})
		}
	}
}

func TestSetupBroker_TrustedChainRefusesAWritableFileAndParent(t *testing.T) {
	root, exe := trustedTree(t)
	require.NoError(t, os.Chmod(exe, 0o775))
	_, ok := trustedChain(exe, ownedByTester, root)
	assert.False(t, ok)

	require.NoError(t, os.Chmod(exe, 0o755))
	require.NoError(t, os.Chmod(filepath.Dir(exe), 0o777))
	_, ok = trustedChain(exe, ownedByTester, root)
	assert.False(t, ok)
}

func TestSetupBroker_TrustedChainRefusesAnOwnerThatIsNotTheAdministrator(t *testing.T) {
	root, exe := trustedTree(t)

	_, ok := trustedChain(exe, func(uid uint32) bool { return uid == uint32(os.Getuid())+1 }, root)

	assert.False(t, ok)
}

func TestSetupBroker_TrustedChainWalksToTheRoot(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("everything belongs to root here")
	}
	_, exe := trustedTree(t)

	_, ok := trustedChain(exe, ownedByTester, "/")

	assert.False(t, ok, "/ belongs to root, so the walk to it refuses a tree the tester owns")
}

func TestSetupBroker_TrustedExecutableNeedsRootOwnership(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("the fixtures belong to root here")
	}
	_, exe := trustedTree(t)

	_, ok := trustedExecutable(exe)
	assert.False(t, ok, "a file the test user owns is not the administrator's")
	_, ok = trustedExecutable(filepath.Join(t.TempDir(), "missing"))
	assert.False(t, ok)
}

func TestSetupBroker_UnixChildEnvironmentIsFixed(t *testing.T) {
	t.Setenv("HOME", "/home/agent")
	t.Setenv("SUDO_USER", "agent")
	t.Setenv("KEYLATCH_CONFIG_DIR", "/agent")

	assert.Equal(t, []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin"}, elevatedEnv("/usr/bin/keylatch"))
}
