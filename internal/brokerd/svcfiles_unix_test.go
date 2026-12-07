//go:build unix

package brokerd

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestHostFilesReadAndHash(t *testing.T) {
	dir := t.TempDir()
	f := &hostFiles{}
	path := filepath.Join(dir, "prog")
	if err := os.WriteFile(path, []byte("#!/bin/sh\necho one\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	head, err := f.Head(path, 2)
	if err != nil || string(head) != "#!" {
		t.Fatalf("head = %q, %v", head, err)
	}
	short := filepath.Join(dir, "short")
	if err := os.WriteFile(short, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if head, err := f.Head(short, 256); err != nil || string(head) != "x" {
		t.Fatalf("a file shorter than the head = %q, %v", head, err)
	}
	if _, err := f.Read(path, 4); err == nil {
		t.Fatal("a file over the limit was read")
	}
	st, err := f.Stat(path)
	if err != nil || st.UID != uint32(os.Getuid()) || !st.Mode.IsRegular() {
		t.Fatalf("stat = %+v, %v", st, err)
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink(path, link); err != nil {
		t.Fatal(err)
	}
	if st, err := f.Stat(link); err != nil || st.Mode.IsRegular() {
		t.Fatalf("a link was taken for a regular file: %+v, %v", st, err)
	}
	// The directory is resolved to what it is, so a link into a directory
	// somebody else controls shows up in the path that is then checked.
	if real, err := f.Resolve(link); err != nil || real != mustEval(t, path) {
		t.Fatalf("resolve = %q, %v", real, err)
	}

	want := sha256.Sum256([]byte("#!/bin/sh\necho one\n"))
	if got, err := f.Hash(path); err != nil || got != hex.EncodeToString(want[:]) {
		t.Fatalf("hash = %q, %v", got, err)
	}
	// An edit changes the digest even when the size stays the same, because
	// the last write moves.
	if err := os.WriteFile(path, []byte("#!/bin/sh\necho two\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(path, time.Now().Add(time.Minute), time.Now().Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	got, err := f.Hash(path)
	edited := sha256.Sum256([]byte("#!/bin/sh\necho two\n"))
	if err != nil || got != hex.EncodeToString(edited[:]) || strings.EqualFold(got, hex.EncodeToString(want[:])) {
		t.Fatalf("the digest of an edited file = %q, %v", got, err)
	}
	if _, err := f.Hash(filepath.Join(dir, "missing")); err == nil {
		t.Fatal("a missing file has a digest")
	}
}

func mustEval(t *testing.T, p string) string {
	t.Helper()
	r, err := filepath.EvalSymlinks(p)
	if err != nil {
		t.Fatal(err)
	}
	return r
}
