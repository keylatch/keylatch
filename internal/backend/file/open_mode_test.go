// Package file_test — directory permission tests for Open.
package file_test

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/keylatch/keylatch/internal/backend/file"
	"github.com/keylatch/keylatch/internal/crypto/envelope"
)

// TestFileBackend_Open_CreatesDirMode verifies that Open creates the directory
// with the correct permissions (0o700).
func TestFileBackend_Open_CreatesDirMode(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows does not enforce POSIX file mode bits")
	}

	parent := t.TempDir()
	dir := filepath.Join(parent, "newvaultdir")

	b, err := file.Open(file.Options{Dir: dir})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer b.Close()

	info, err := os.Stat(dir)
	if err != nil {
		t.Fatalf("Stat: %v", err)
	}
	if info.Mode().Perm() != 0o700 {
		t.Errorf("vault dir mode: got %04o, want 0700", info.Mode().Perm())
	}
}

// TestFileBackend_OpenWithKeyring_CreatesDirMode verifies OpenWithKeyring creates
// the directory with the correct permissions.
func TestFileBackend_OpenWithKeyring_CreatesDirMode(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows does not enforce POSIX file mode bits")
	}

	parent := t.TempDir()
	dir := filepath.Join(parent, "keyringvaultdir")
	kr, _ := buildKeyring(t, parent, envelope.XChaCha20Poly1305)
	defer kr.Zero()

	b, err := file.OpenWithKeyring(file.Options{Dir: dir}, kr)
	if err != nil {
		t.Fatalf("OpenWithKeyring: %v", err)
	}
	defer b.Close()

	info, err := os.Stat(dir)
	if err != nil {
		t.Fatalf("Stat: %v", err)
	}
	if info.Mode().Perm() != 0o700 {
		t.Errorf("vault dir mode: got %04o, want 0700", info.Mode().Perm())
	}
}
