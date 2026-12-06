//go:build !windows

package redactor

import (
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A file swapped for a pipe or a link after the walk saw it must neither stall
// the scan nor send it somewhere else.
func TestOpenRegularRefusesLinksAndPipes(t *testing.T) {
	dir := t.TempDir()
	regular := filepath.Join(dir, "f")
	require.NoError(t, os.WriteFile(regular, []byte("x"), 0o600))
	f, err := openRegular(dir, regular)
	require.NoError(t, err)
	require.NotNil(t, f)
	_ = f.Close()

	link := filepath.Join(dir, "link")
	require.NoError(t, os.Symlink(regular, link))
	_, err = openRegular(dir, link)
	assert.True(t, errors.Is(err, syscall.ELOOP), "a link is not followed: %v", err)

	fifo := filepath.Join(dir, "fifo")
	require.NoError(t, syscall.Mkfifo(fifo, 0o600))
	done := make(chan struct{})
	go func() {
		defer close(done)
		f, err := openRegular(dir, fifo)
		assert.NoError(t, err)
		assert.Nil(t, f, "a pipe is not a file to scan")
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("opening a pipe stalled")
	}
}

// A directory on the way swapped for a link is not followed either.
func TestOpenRegularDoesNotFollowADirectoryLink(t *testing.T) {
	root := t.TempDir()
	outside := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(outside, "secret"), []byte("x"), 0o600))
	require.NoError(t, os.Symlink(outside, filepath.Join(root, "sub")))
	_, err := openRegular(root, filepath.Join(root, "sub", "secret"))
	assert.Error(t, err, "a link on the way to the file is refused")
	_, err = openRegular(root, filepath.Join(outside, "secret"))
	assert.Error(t, err, "a path outside the root is refused")
}
