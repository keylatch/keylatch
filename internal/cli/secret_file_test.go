package cli

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestWriteSecretFile_ReplacesAtomically(t *testing.T) {
	p := filepath.Join(t.TempDir(), "tok")
	require.NoError(t, writeSecretFile(p, []byte("fake-one")))
	require.NoError(t, writeSecretFile(p, []byte("fake-two")))
	got, err := readSecretFile(p)
	require.NoError(t, err)
	assert.Equal(t, "fake-two", got)
	entries, _ := os.ReadDir(filepath.Dir(p))
	assert.Len(t, entries, 1)
}

func TestReadSecretFile_Refusals(t *testing.T) {
	dir := t.TempDir()
	multi := filepath.Join(dir, "multi")
	require.NoError(t, os.WriteFile(multi, []byte("a\nb\n"), 0o600))
	_, err := readSecretFile(multi)
	assert.ErrorContains(t, err, "exactly one line")

	_, err = readSecretFile(dir)
	assert.ErrorContains(t, err, "not a regular file")

	if runtime.GOOS == "windows" {
		return
	}
	open := filepath.Join(dir, "open")
	require.NoError(t, os.WriteFile(open, []byte("fake\n"), 0o644))
	_, err = readSecretFile(open)
	assert.ErrorContains(t, err, "chmod 600")

	link := filepath.Join(dir, "link")
	require.NoError(t, os.Symlink(multi, link))
	_, err = readSecretFile(link)
	assert.ErrorContains(t, err, "symlink")
}
