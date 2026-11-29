//go:build darwin

package keys

import (
	"path/filepath"
	"testing"
)

func TestDefaultRootStoreIsAFileUnlessTheKeychainLayerIsOn(t *testing.T) {
	dir := t.TempDir()
	got, ok := DefaultRootStore(dir, "/usr/local/libexec/keylatchd", nil).(SealedFile)
	if !ok {
		t.Fatalf("the default root store is not a file")
	}
	if want := filepath.Join(dir, "keys", "root.key"); got.Path != want {
		t.Fatalf("root file is %q, want %q", got.Path, want)
	}
}

func TestDefaultRootStoreUsesTheKeychainWhenSignedBuildsTurnItOn(t *testing.T) {
	old := keychainLayer
	keychainLayer = "on"
	t.Cleanup(func() { keychainLayer = old })
	_, isFile := DefaultRootStore(t.TempDir(), "/usr/local/libexec/keylatchd", nil).(SealedFile)
	if want := keychainRootStore("/usr/local/libexec/keylatchd") == nil; isFile != want {
		t.Fatalf("with the keychain layer on, file root = %v, want %v", isFile, want)
	}
}
