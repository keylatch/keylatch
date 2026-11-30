package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestKeylatchNextTo(t *testing.T) {
	for _, tc := range []struct {
		goos, file string
	}{
		{"linux", "keylatch"},
		{"darwin", "keylatch"},
		{"windows", "keylatch.exe"},
	} {
		t.Run(tc.goos, func(t *testing.T) {
			dir := t.TempDir()
			self := filepath.Join(dir, "keylatchd")
			if _, err := keylatchNextTo(self, tc.goos); err == nil {
				t.Fatal("found a keylatch executable in an empty directory")
			}
			want := filepath.Join(dir, tc.file)
			if err := os.WriteFile(want, nil, 0o755); err != nil {
				t.Fatal(err)
			}
			got, err := keylatchNextTo(self, tc.goos)
			if err != nil || got != want {
				t.Fatalf("keylatchNextTo = %q, %v; want %q", got, err, want)
			}
		})
	}
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "keylatch"), 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := keylatchNextTo(filepath.Join(dir, "keylatchd"), "linux"); err == nil {
		t.Fatal("a directory named keylatch counted as the executable")
	}
}
