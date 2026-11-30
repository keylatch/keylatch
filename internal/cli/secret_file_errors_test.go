package cli

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestWriteSecretFileRefusals(t *testing.T) {
	err := writeSecretFile("", []byte("fake"))
	assert.ErrorContains(t, err, "no file given")

	dir := t.TempDir()
	blocker := filepath.Join(dir, "blocker")
	require.NoError(t, os.WriteFile(blocker, []byte("x"), 0o600))
	err = writeSecretFile(filepath.Join(blocker, "sub", "tok"), []byte("fake"))
	assert.ErrorContains(t, err, "create")

	// A directory in the way is not replaced.
	target := filepath.Join(dir, "tok")
	require.NoError(t, os.Mkdir(target, 0o700))
	err = writeSecretFile(target, []byte("fake"))
	assert.ErrorContains(t, err, "not a regular file")
	entries, readErr := os.ReadDir(dir)
	require.NoError(t, readErr)
	assert.Len(t, entries, 2, "no temporary file may be left behind")
}

func TestWriteSecretFileDoesNotFollowASymlink(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("creating symlinks needs a privilege on Windows")
	}
	dir := t.TempDir()
	elsewhere := filepath.Join(dir, "elsewhere")
	require.NoError(t, os.WriteFile(elsewhere, []byte("untouched"), 0o600))
	link := filepath.Join(dir, "tok")
	require.NoError(t, os.Symlink(elsewhere, link))

	err := writeSecretFile(link, []byte("fake-value"))
	assert.ErrorContains(t, err, "symlink")
	data, readErr := os.ReadFile(elsewhere)
	require.NoError(t, readErr)
	assert.Equal(t, "untouched", string(data))
}

func TestPendingSecretFileAbortLeavesTheTargetAlone(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "nested", "tok")
	p, err := prepareSecretFile(target)
	require.NoError(t, err)
	p.abort()
	entries, err := os.ReadDir(filepath.Dir(target))
	require.NoError(t, err)
	assert.Empty(t, entries)
	_, statErr := os.Stat(target)
	assert.True(t, os.IsNotExist(statErr))

	// A target that appears as a link between prepare and commit is not followed.
	if runtime.GOOS == "windows" {
		return
	}
	p, err = prepareSecretFile(target)
	require.NoError(t, err)
	other := filepath.Join(dir, "other")
	require.NoError(t, os.WriteFile(other, []byte("untouched"), 0o600))
	require.NoError(t, os.Symlink(other, target))
	err = p.commit([]byte("fake-value"))
	assert.ErrorContains(t, err, "symlink")
	data, readErr := os.ReadFile(other)
	require.NoError(t, readErr)
	assert.Equal(t, "untouched", string(data))
	entries, err = os.ReadDir(filepath.Dir(target))
	require.NoError(t, err)
	assert.Len(t, entries, 1, "the temporary file must be removed")
}

func TestReadSecretFileReportsMissingAndEmptyFiles(t *testing.T) {
	dir := t.TempDir()
	_, err := readSecretFile(filepath.Join(dir, "none"))
	assert.ErrorContains(t, err, "read")

	empty := filepath.Join(dir, "empty")
	require.NoError(t, os.WriteFile(empty, []byte("\n"), 0o600))
	_, err = readSecretFile(empty)
	assert.ErrorContains(t, err, "exactly one line")
}

func TestSecretFileUnreadableAndUnwritableLocations(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("directory and file modes do not restrict this account")
	}
	dir := t.TempDir()

	locked := filepath.Join(dir, "locked")
	require.NoError(t, os.Mkdir(locked, 0o500))
	t.Cleanup(func() { _ = os.Chmod(locked, 0o700) })
	err := writeSecretFile(filepath.Join(locked, "tok"), []byte("fake"))
	assert.ErrorContains(t, err, "write")

	writeOnly := filepath.Join(dir, "write-only")
	require.NoError(t, os.WriteFile(writeOnly, []byte("fake\n"), 0o200))
	_, err = readSecretFile(writeOnly)
	assert.ErrorContains(t, err, "read")
}

func TestCheckSecretFileTargetReportsAnUnexaminablePath(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows reports a file used as a directory as not found")
	}
	blocker := filepath.Join(t.TempDir(), "blocker")
	require.NoError(t, os.WriteFile(blocker, []byte("x"), 0o600))
	err := checkSecretFileTarget(filepath.Join(blocker, "tok"))
	assert.ErrorContains(t, err, "check")
}
