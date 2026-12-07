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

func TestAdminGroupMayWrite(t *testing.T) {
	assert.True(t, adminGroupMayWrite(0o755, 0))
	assert.False(t, adminGroupMayWrite(0o775, 0), "group writable")
	assert.False(t, adminGroupMayWrite(0o757, 0), "world writable")
	assert.Equal(t, runtime.GOOS == "darwin", adminGroupMayWrite(0o775, macAdminGroup), "the macOS admin group may own application directories")
}

func TestOnlyOwnerWrites(t *testing.T) {
	assert.True(t, onlyOwnerWrites(0o755, 0))
	assert.False(t, onlyOwnerWrites(0o775, 0), "group writable")
	assert.False(t, onlyOwnerWrites(0o757, 0), "world writable")
	assert.False(t, onlyOwnerWrites(0o775, macAdminGroup), "a program run by path has no digest to make the admin group's write safe")
}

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
	require.NoError(t, os.WriteFile(exe, []byte("x"), 0o755)) //nolint:gosec // an executable test file
	return root, exe
}

func TestTrustedChain_AcceptsAClosedTree(t *testing.T) {
	root, exe := trustedTree(t)

	got, ok := TrustedChain(exe, ownedByTester, root)

	assert.True(t, ok)
	assert.Equal(t, exe, got)
}

func TestTrustedChain_ReturnsTheResolvedPathOfALink(t *testing.T) {
	root, exe := trustedTree(t)
	link := filepath.Join(root, "link")
	require.NoError(t, os.Symlink(exe, link))

	got, ok := TrustedChain(link, ownedByTester, root)

	assert.True(t, ok)
	assert.Equal(t, exe, got, "the file that is run is the one that was checked, not the link")
}

func TestTrustedChain_RefusesAWritableAncestor(t *testing.T) {
	for name, mode := range map[string]os.FileMode{"group": 0o775, "other": 0o757} {
		for _, dir := range []string{"", "a"} {
			t.Run(name+" "+dir, func(t *testing.T) {
				root, exe := trustedTree(t)
				target := filepath.Join(root, dir)
				require.NoError(t, os.Chmod(target, mode))        //nolint:gosec // the test opens the directory on purpose
				t.Cleanup(func() { _ = os.Chmod(target, 0o755) }) //nolint:gosec // restores the fixture

				_, ok := TrustedChain(exe, ownedByTester, root)

				assert.False(t, ok, "a directory above the parent that others can write to lets them swap the tree")
			})
		}
	}
}

func TestTrustedChain_RefusesAWritableFileAndParent(t *testing.T) {
	root, exe := trustedTree(t)
	require.NoError(t, os.Chmod(exe, 0o775)) //nolint:gosec // the test opens the file on purpose
	_, ok := TrustedChain(exe, ownedByTester, root)
	assert.False(t, ok)

	require.NoError(t, os.Chmod(exe, 0o755))               //nolint:gosec // restores the fixture
	require.NoError(t, os.Chmod(filepath.Dir(exe), 0o777)) //nolint:gosec // the test opens the directory on purpose
	_, ok = TrustedChain(exe, ownedByTester, root)
	assert.False(t, ok)
}

func TestTrustedChain_RefusesAnOwnerThatIsNotTheAdministrator(t *testing.T) {
	root, exe := trustedTree(t)

	_, ok := TrustedChain(exe, func(uid uint32) bool { return uid == uint32(os.Getuid())+1 }, root) //nolint:gosec // a uid, which fits

	assert.False(t, ok)
}

func TestTrustedChain_WalksToTheRoot(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("everything belongs to root here")
	}
	_, exe := trustedTree(t)

	_, ok := TrustedChain(exe, ownedByTester, "/")

	assert.False(t, ok, "/ belongs to root, so the walk to it refuses a tree the tester owns")
}

func TestElevatedEnv_IsFixed(t *testing.T) {
	t.Setenv("HOME", "/home/agent")
	t.Setenv("SUDO_USER", "agent")
	t.Setenv("KEYLATCH_CONFIG_DIR", "/agent")

	assert.Equal(t, []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin"}, ElevatedEnv("/usr/bin/keylatch"))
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
