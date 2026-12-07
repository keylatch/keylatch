package brokerstore

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/keylatch/keylatch/internal/backend"
)

// steppedStore is a store whose clock moves on at every reading, so two writes
// never carry the same stamp.
func steppedStore(t *testing.T) *Store {
	t.Helper()
	s := newStore(t, newKeys(t), t.TempDir(), "1000")
	at := time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)
	s.now = func() time.Time { at = at.Add(time.Second); return at }
	return s
}

func historyFiles(t *testing.T, s *Store) int {
	t.Helper()
	files, err := filepath.Glob(filepath.Join(s.dir, "*.v*.json"))
	if err != nil {
		t.Fatal(err)
	}
	return len(files)
}

func current(t *testing.T, s *Store, p string) (string, int) {
	t.Helper()
	v, m, err := s.Get(context.Background(), p)
	if err != nil {
		t.Fatal(err)
	}
	return string(v), m.Version
}

func TestRestorePutsTheEarlierValueBackWithoutAStrayVersion(t *testing.T) {
	ctx := context.Background()
	s := steppedStore(t)
	if _, err := s.Put(ctx, "a/b", []byte("one")); err != nil {
		t.Fatal(err)
	}
	exp := time.Date(2031, 1, 1, 0, 0, 0, 0, time.UTC)
	if err := s.SetExpiry(ctx, "a/b", exp); err != nil {
		t.Fatal(err)
	}
	before, err := s.List(ctx, "")
	if err != nil {
		t.Fatal(err)
	}
	prior, w, err := s.PutWithPrior(ctx, "a/b", []byte("two"), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer prior.Wipe()
	if v, ver := current(t, s, "a/b"); v != "two" || ver != 2 {
		t.Fatalf("after the write: %q v%d", v, ver)
	}
	if err := s.Restore(ctx, prior, w); err != nil {
		t.Fatal(err)
	}
	if v, ver := current(t, s, "a/b"); v != "one" || ver != 1 {
		t.Fatalf("after the restore: %q v%d", v, ver)
	}
	if at, _ := s.ExpiresAt(ctx, "a/b"); at == nil || !at.Equal(exp) {
		t.Fatalf("expiry after the restore = %v", at)
	}
	if n := historyFiles(t, s); n != 0 {
		t.Fatalf("%d history files left", n)
	}
	after, _ := s.List(ctx, "")
	if len(after) != len(before) || after[0].Path != before[0].Path || after[0].Version != before[0].Version {
		t.Fatalf("list changed: %v -> %v", before, after)
	}
	if _, err := s.Put(ctx, "a/b", []byte("three")); err != nil {
		t.Fatal(err)
	}
	if _, ver := current(t, s, "a/b"); ver != 2 {
		t.Fatalf("next put is v%d, want 2", ver)
	}
}

func TestRestoreRemovesASecretThatWasNew(t *testing.T) {
	ctx := context.Background()
	s := steppedStore(t)
	prior, w, err := s.PutWithPrior(ctx, "a/new", []byte("v"), nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Restore(ctx, prior, w); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.Get(ctx, "a/new"); !errors.Is(err, backend.ErrNotFound) {
		t.Fatalf("get = %v, want not found", err)
	}
}

func TestRestoreLeavesALaterChangeAlone(t *testing.T) {
	ctx := context.Background()
	cases := map[string]func(s *Store){
		"deleted":   func(s *Store) { _ = s.Delete(ctx, "a/b") },
		"set again": func(s *Store) { _, _ = s.Put(ctx, "a/b", []byte("later")) },
		"deleted and set again": func(s *Store) {
			_ = s.Delete(ctx, "a/b")
			_, _ = s.Put(ctx, "a/b", []byte("later"))
		},
	}
	for name, change := range cases {
		for _, existed := range []bool{true, false} {
			t.Run(name+map[bool]string{true: " over a secret", false: " over a new one"}[existed], func(t *testing.T) {
				s := steppedStore(t)
				if existed {
					if _, err := s.Put(ctx, "a/b", []byte("one")); err != nil {
						t.Fatal(err)
					}
				}
				prior, w, err := s.PutWithPrior(ctx, "a/b", []byte("two"), nil)
				if err != nil {
					t.Fatal(err)
				}
				change(s)
				_, _, getErr := s.Get(ctx, "a/b")
				wantFound := getErr == nil
				if err := s.Restore(ctx, prior, w); !errors.Is(err, ErrSuperseded) {
					t.Fatalf("restore = %v, want ErrSuperseded", err)
				}
				v, _, err := s.Get(ctx, "a/b")
				if (err == nil) != wantFound {
					t.Fatalf("the restore changed whether the secret exists: %v", err)
				}
				if wantFound && string(v) != "later" {
					t.Fatalf("value = %q, want later", v)
				}
			})
		}
	}
}

func TestRestoreExpiry(t *testing.T) {
	ctx := context.Background()
	first := time.Date(2031, 1, 1, 0, 0, 0, 0, time.UTC)
	second := first.Add(24 * time.Hour)

	s := steppedStore(t)
	if _, err := s.Put(ctx, "a/b", []byte("one")); err != nil {
		t.Fatal(err)
	}
	before, w, err := s.SetExpiryWithPrior(ctx, "a/b", first)
	if err != nil || before != nil {
		t.Fatalf("first expiry = %v, %v", before, err)
	}
	if err := s.RestoreExpiry(ctx, before, w); err != nil {
		t.Fatal(err)
	}
	if at, _ := s.ExpiresAt(ctx, "a/b"); at != nil {
		t.Fatalf("expiry after the restore = %v, want none", at)
	}

	_ = s.SetExpiry(ctx, "a/b", first)
	before, w, err = s.SetExpiryWithPrior(ctx, "a/b", second)
	if err != nil || before == nil || !before.Equal(first) {
		t.Fatalf("second expiry = %v, %v", before, err)
	}
	if err := s.RestoreExpiry(ctx, before, w); err != nil {
		t.Fatal(err)
	}
	if at, _ := s.ExpiresAt(ctx, "a/b"); at == nil || !at.Equal(first) {
		t.Fatalf("expiry after the restore = %v, want %v", at, first)
	}

	// A new value, another expiry or a deletion since is left alone.
	for name, change := range map[string]func(){
		"new value":      func() { _, _ = s.Put(ctx, "a/b", []byte("two")) },
		"another expiry": func() { _ = s.SetExpiry(ctx, "a/b", first.Add(time.Hour)) },
		"deleted":        func() { _ = s.Delete(ctx, "a/b") },
	} {
		_, _ = s.Put(ctx, "a/b", []byte("base"))
		_ = s.SetExpiry(ctx, "a/b", first)
		before, w, err := s.SetExpiryWithPrior(ctx, "a/b", second)
		if err != nil {
			t.Fatal(err)
		}
		change()
		want, _ := s.ExpiresAt(ctx, "a/b")
		if err := s.RestoreExpiry(ctx, before, w); !errors.Is(err, ErrSuperseded) {
			t.Fatalf("%s: restore = %v, want ErrSuperseded", name, err)
		}
		if got, _ := s.ExpiresAt(ctx, "a/b"); !sameTime(got, want) {
			t.Fatalf("%s: the restore changed the expiry to %v", name, got)
		}
	}
}

func TestPutWithPriorLeavesNothingWhenItFails(t *testing.T) {
	ctx := context.Background()
	s := steppedStore(t)
	if _, err := s.Put(ctx, "a/b", []byte("one")); err != nil {
		t.Fatal(err)
	}
	// The history copy of version 1 is written, then the new record fails.
	renames := 0
	s.rename = func(oldpath, newpath string) error {
		renames++
		if renames == 2 {
			return errors.New("disk full")
		}
		return os.Rename(oldpath, newpath)
	}
	if _, _, err := s.PutWithPrior(ctx, "a/b", []byte("two"), nil); err == nil {
		t.Fatal("a put whose record could not be written succeeded")
	}
	if renames != 2 {
		t.Fatalf("%d renames, want the history copy and the record", renames)
	}
	s.rename = os.Rename
	if v, ver := current(t, s, "a/b"); v != "one" || ver != 1 {
		t.Fatalf("after the failed put: %q v%d", v, ver)
	}
	if n := historyFiles(t, s); n != 0 {
		t.Fatalf("%d history files left", n)
	}
}
