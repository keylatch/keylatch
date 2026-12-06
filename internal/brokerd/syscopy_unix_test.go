//go:build !windows

package brokerd

import (
	"context"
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
