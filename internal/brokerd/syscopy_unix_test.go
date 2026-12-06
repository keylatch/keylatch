//go:build !windows

// The tests of the macOS layout that rely on unix modes, owners and links; the
// code they exercise never runs on Windows.

package brokerd

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestChmodCheckedRefusesAHardLinkAPipeAndAForeignOwner(t *testing.T) {
	dir := t.TempDir()
	file := writeSource(t, dir, "root.key", "x")
	require.NoError(t, os.Chmod(file, 0o644))
	require.NoError(t, chmodChecked(file, 0o400, false, nil))
	info, _ := os.Stat(file)
	assert.Equal(t, os.FileMode(0o400), info.Mode().Perm())
	require.NoError(t, chmodChecked(dir, 0o700, true, nil))
	require.Error(t, chmodChecked(file, 0o400, true, nil), "a file where a directory is expected")

	hard := filepath.Join(dir, "other-name")
	require.NoError(t, os.Link(file, hard))
	require.NoError(t, os.Chmod(hard, 0o644))
	err := chmodChecked(file, 0o400, false, nil)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "hard link")
	info, _ = os.Stat(hard)
	assert.Equal(t, os.FileMode(0o644), info.Mode().Perm(), "the other name was not changed")
	require.NoError(t, os.Remove(hard))

	fifo := filepath.Join(dir, "pipe")
	require.NoError(t, syscall.Mkfifo(fifo, 0o600))
	require.Error(t, chmodChecked(fifo, 0o400, false, nil))

	err = chmodChecked(file, 0o400, false, func(uint32) bool { return false })
	require.Error(t, err)
	assert.Contains(t, err.Error(), "belongs to user")
}

func TestMacInstallRefusesAPipeAtTheRootFile(t *testing.T) {
	run := &scriptRunner{
		fail: map[string]error{"dscl . -read /Users/_keylatch": errScript, "launchctl print": errScript},
		out:  map[string]string{"dscl . -list /Users UniqueID": "root 0\n", "dscl . -list /Groups PrimaryGroupID": "wheel 0\n"},
	}
	in := macInstaller(t, run, &fakeStore{exists: true})
	keysDir := filepath.Join(in.Root, macStateDir, "keys")
	require.NoError(t, os.MkdirAll(keysDir, 0o700))
	require.NoError(t, syscall.Mkfifo(filepath.Join(keysDir, "root.key"), 0o600))
	in.Own = func(string) error { return nil }
	_, err := in.Install(context.Background())
	require.Error(t, err)
}

func TestMacInstallDoesNotFollowALinkInTheStateDirectory(t *testing.T) {
	for name, plant := range map[string]func(t *testing.T, state, outside string){
		"state directory": func(t *testing.T, state, outside string) {
			require.NoError(t, os.MkdirAll(filepath.Dir(state), 0o755))
			require.NoError(t, os.Symlink(outside, state))
		},
		"keys directory": func(t *testing.T, state, outside string) {
			require.NoError(t, os.MkdirAll(state, 0o755))
			require.NoError(t, os.Symlink(outside, filepath.Join(state, "keys")))
		},
		"root file, dangling": func(t *testing.T, state, outside string) {
			require.NoError(t, os.MkdirAll(filepath.Join(state, "keys"), 0o700))
			require.NoError(t, os.Symlink(filepath.Join(outside, "planted"), filepath.Join(state, "keys", "root.key")))
		},
	} {
		t.Run(name, func(t *testing.T) {
			run := &scriptRunner{
				fail: map[string]error{"dscl . -read /Users/_keylatch": errScript, "launchctl print": errScript},
				out:  map[string]string{"dscl . -list /Users UniqueID": "root 0\n", "dscl . -list /Groups PrimaryGroupID": "wheel 0\n"},
			}
			in := macInstaller(t, run, &fakeStore{})
			var owned []string
			in.Own = func(p string) error { owned = append(owned, p); return nil }
			outside := t.TempDir()
			require.NoError(t, os.Chmod(outside, 0o755))
			plant(t, filepath.Join(in.Root, macStateDir), outside)
			if _, err := os.Lstat(filepath.Join(in.Root, macStateDir)); err != nil && name != "state directory" {
				t.Skip("no symbolic links here")
			}
			_, err := in.Install(context.Background())
			require.Error(t, err)
			assert.Contains(t, err.Error(), "symbolic link")
			assert.Empty(t, owned, "nothing was given away")
			entries, _ := os.ReadDir(outside)
			assert.Empty(t, entries, "nothing was created where the link points")
			info, _ := os.Stat(outside)
			assert.Equal(t, os.FileMode(0o755), info.Mode().Perm())
			assert.False(t, run.called("dscl . -create /Users/_keylatch"), "the install stopped before it changed the system")
		})
	}
}

func TestNoFollowHelpersRefuseALink(t *testing.T) {
	dir := t.TempDir()
	target := writeSource(t, dir, "target", "x")
	require.NoError(t, os.Chmod(target, 0o644))
	link := filepath.Join(dir, "link")
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("no symbolic links here: %v", err)
	}
	require.Error(t, chmodChecked(link, 0o400, false, nil))
	info, _ := os.Stat(target)
	assert.Equal(t, os.FileMode(0o644), info.Mode().Perm())
	require.Error(t, createNoFollow(link, []byte("y"), 0o400))
	dangling := filepath.Join(dir, "dangling")
	require.NoError(t, os.Symlink(filepath.Join(dir, "nowhere"), dangling))
	require.Error(t, createNoFollow(dangling, []byte("z"), 0o400))
	assert.NoFileExists(t, filepath.Join(dir, "nowhere"))
}

func TestMacInstallRefusesAHardLinkToTheRootFile(t *testing.T) {
	run := &scriptRunner{
		fail: map[string]error{"dscl . -read /Users/_keylatch": errScript, "launchctl print": errScript},
		out:  map[string]string{"dscl . -list /Users UniqueID": "root 0\n", "dscl . -list /Groups PrimaryGroupID": "wheel 0\n"},
	}
	in := macInstaller(t, run, &fakeStore{})
	var owned []string
	in.Own = func(p string) error { owned = append(owned, p); return nil }
	keysDir := filepath.Join(in.Root, macStateDir, "keys")
	require.NoError(t, os.MkdirAll(keysDir, 0o700))
	secret := writeSource(t, t.TempDir(), "root-owned-file", "secret")
	require.NoError(t, os.Chmod(secret, 0o644))
	if err := os.Link(secret, filepath.Join(keysDir, "root.key")); err != nil {
		t.Skipf("no hard links here: %v", err)
	}
	_, err := in.Install(context.Background())
	require.Error(t, err)
	assert.Contains(t, err.Error(), "hard link")
	info, _ := os.Stat(secret)
	assert.Equal(t, os.FileMode(0o644), info.Mode().Perm(), "the file the name was linked to is unchanged")
	assert.NotContains(t, owned, filepath.Join(keysDir, "root.key"))
}

func TestMacInstallMakesTheBrokerLogInVarLogAndRemovesTheOldOne(t *testing.T) {
	in := macLogInstaller(t)
	var owned []string
	in.ownLog = recordLogOwner(&owned)
	state := filepath.Join(in.Root, macStateDir)
	require.NoError(t, os.MkdirAll(filepath.Join(state, "run"), 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(state, "run", "broker.log"), []byte("old run log"), 0o644))
	require.NoError(t, os.WriteFile(filepath.Join(state, "broker.log"), []byte("old state log"), 0o644))
	_, err := in.Install(context.Background())
	require.NoError(t, err)

	log := filepath.Join(in.Root, macBrokerLog)
	info, err := os.Lstat(log)
	require.NoError(t, err)
	assert.True(t, info.Mode().IsRegular())
	assert.Equal(t, os.FileMode(0o600), info.Mode().Perm())
	assert.Equal(t, []string{log}, owned, "given to the broker's account through its descriptor")
	assert.Empty(t, readFile(t, log), "nothing was moved into it")
	assert.NoFileExists(t, filepath.Join(state, "broker.log"), "the property list names the log in /var/log, so the old one goes")
	assert.NoDirExists(t, filepath.Join(state, "run"))
}

func TestMacInstallReplacesALogAnotherAccountOwnsWithoutChowningIt(t *testing.T) {
	in := macLogInstaller(t)
	log := filepath.Join(in.Root, macBrokerLog)
	require.NoError(t, os.MkdirAll(filepath.Dir(log), 0o755))
	require.NoError(t, os.WriteFile(log, []byte("planted"), 0o666))
	// Holding the planted file open keeps its inode allocated, so the file made in
	// its place cannot be given the same inode number once the name is unlinked.
	planted, err := os.Open(log) //nolint:gosec // G304: a path under the test's root
	require.NoError(t, err)
	t.Cleanup(func() { _ = planted.Close() })
	before, err := planted.Stat()
	require.NoError(t, err)
	in.logOwners = func(uint32) bool { return false } // the file belongs to someone else
	var owned []string
	in.ownLog = recordLogOwner(&owned)
	_, err = in.Install(context.Background())
	require.NoError(t, err)
	after, err := os.Stat(log)
	require.NoError(t, err)
	assert.False(t, os.SameFile(before, after), "a new file took the name")
	held, err := io.ReadAll(planted)
	require.NoError(t, err)
	assert.Equal(t, "planted", string(held), "the planted file was unlinked, not written")
	still, err := planted.Stat()
	require.NoError(t, err)
	assert.Equal(t, before.Mode().Perm(), still.Mode().Perm(), "the planted file's mode was not changed")
	assert.Empty(t, readFile(t, log))
	assert.Equal(t, os.FileMode(0o600), after.Mode().Perm())
	assert.Equal(t, []string{log}, owned, "only the new file was given to the broker's account")
}

func TestMacInstallKeepsAnExistingBrokerLogAndRefusesALinkAtItsName(t *testing.T) {
	in := macLogInstaller(t)
	log := filepath.Join(in.Root, macBrokerLog)
	require.NoError(t, os.MkdirAll(filepath.Dir(log), 0o755))
	require.NoError(t, os.WriteFile(log, []byte("earlier output"), 0o600))
	_, err := in.Install(context.Background())
	require.NoError(t, err)
	assert.Equal(t, "earlier output", readFile(t, log))
	info, _ := os.Stat(log)
	assert.Equal(t, os.FileMode(0o600), info.Mode().Perm())

	in = macLogInstaller(t)
	log = filepath.Join(in.Root, macBrokerLog)
	require.NoError(t, os.MkdirAll(filepath.Dir(log), 0o755))
	target := writeSource(t, t.TempDir(), "victim", "do not touch")
	if err := os.Symlink(target, log); err != nil {
		t.Skipf("no symbolic links here: %v", err)
	}
	_, err = in.Install(context.Background())
	require.Error(t, err)
	assert.Equal(t, "do not touch", readFile(t, target))

	in = macLogInstaller(t)
	log = filepath.Join(in.Root, macBrokerLog)
	require.NoError(t, os.MkdirAll(filepath.Dir(log), 0o755))
	require.NoError(t, os.Link(writeSource(t, t.TempDir(), "other", "x"), log))
	_, err = in.Install(context.Background())
	require.Error(t, err, "a log with a second name is refused")
}
