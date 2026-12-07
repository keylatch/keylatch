package oskeystoretest

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"slices"
	"testing"

	"github.com/keylatch/keylatch/internal/oskeystore"
)

// ContractOptions tunes RunContract for one store.
type ContractOptions struct {
	// MaxValue, when above zero, is the largest accepted value; one more byte must give ErrTooLarge.
	MaxValue int
	// ServicePrefix names the services the contract writes; empty means "dev.keylatch.contract".
	// Every run appends a random suffix, and the items are deleted afterwards.
	ServicePrefix string
}

// RunContract checks the behaviour every oskeystore.Store shares. open returns a fresh store for each subtest.
func RunContract(t *testing.T, open func(t *testing.T) oskeystore.Store, opts ContractOptions) {
	t.Helper()
	prefix := opts.ServicePrefix
	if prefix == "" {
		prefix = "dev.keylatch.contract"
	}
	var b [6]byte
	if _, err := rand.Read(b[:]); err != nil {
		t.Fatal(err)
	}
	svc := prefix + "." + hex.EncodeToString(b[:])
	ctx := context.Background()

	fresh := func(t *testing.T) oskeystore.Store {
		t.Helper()
		s := open(t)
		t.Cleanup(func() {
			for _, service := range []string{svc, svc + ".other"} {
				accts, err := s.List(ctx, service)
				if err != nil {
					continue
				}
				for _, a := range accts {
					_ = s.Delete(ctx, service, a)
				}
			}
		})
		return s
	}

	t.Run("name", func(t *testing.T) {
		if fresh(t).Name() == "" {
			t.Fatal("Name is empty")
		}
	})
	t.Run("set get roundtrip and overwrite", func(t *testing.T) {
		s := fresh(t)
		want := []byte{0, 1, 2, 255, 0, 'x'}
		must(t, s.Set(ctx, svc, "a", want))
		got, err := s.Get(ctx, svc, "a")
		must(t, err)
		if !bytes.Equal(got, want) {
			t.Fatalf("got %v, want %v", got, want)
		}
		must(t, s.Set(ctx, svc, "a", []byte("second")))
		got, err = s.Get(ctx, svc, "a")
		must(t, err)
		if string(got) != "second" {
			t.Fatalf("overwrite gave %q", got)
		}
	})
	t.Run("returned value is a copy", func(t *testing.T) {
		s := fresh(t)
		must(t, s.Set(ctx, svc, "a", []byte("abc")))
		got, err := s.Get(ctx, svc, "a")
		must(t, err)
		got[0] = 'z'
		again, err := s.Get(ctx, svc, "a")
		must(t, err)
		if string(again) != "abc" {
			t.Fatalf("stored value changed to %q", again)
		}
	})
	t.Run("missing items", func(t *testing.T) {
		s := fresh(t)
		if _, err := s.Get(ctx, svc, "nope"); !errors.Is(err, oskeystore.ErrNotFound) {
			t.Fatalf("Get missing: %v", err)
		}
		if err := s.Delete(ctx, svc, "nope"); !errors.Is(err, oskeystore.ErrNotFound) {
			t.Fatalf("Delete missing: %v", err)
		}
	})
	t.Run("delete", func(t *testing.T) {
		s := fresh(t)
		must(t, s.Set(ctx, svc, "a", []byte("v")))
		must(t, s.Delete(ctx, svc, "a"))
		if _, err := s.Get(ctx, svc, "a"); !errors.Is(err, oskeystore.ErrNotFound) {
			t.Fatalf("Get after delete: %v", err)
		}
	})
	t.Run("list is sorted and scoped to the service", func(t *testing.T) {
		s := fresh(t)
		for _, a := range []string{"b", "c", "a"} {
			must(t, s.Set(ctx, svc, a, []byte(a)))
		}
		must(t, s.Set(ctx, svc+".other", "z", []byte("z")))
		got, err := s.List(ctx, svc)
		must(t, err)
		if !slices.Equal(got, []string{"a", "b", "c"}) {
			t.Fatalf("List = %v", got)
		}
		empty, err := s.List(ctx, svc+".none")
		must(t, err)
		if len(empty) != 0 {
			t.Fatalf("List of unused service = %v", empty)
		}
	})
	t.Run("accounts with unicode and separators", func(t *testing.T) {
		s := fresh(t)
		accts := []string{"team/app/token", "ünïcode-日本", "with space", "a:b@c"}
		for _, a := range accts {
			must(t, s.Set(ctx, svc, a, []byte(a)))
		}
		for _, a := range accts {
			got, err := s.Get(ctx, svc, a)
			must(t, err)
			if string(got) != a {
				t.Fatalf("account %q returned %q", a, got)
			}
		}
		listed, err := s.List(ctx, svc)
		must(t, err)
		want := slices.Clone(accts)
		slices.Sort(want)
		if !slices.Equal(listed, want) {
			t.Fatalf("List = %q, want %q", listed, want)
		}
	})
	t.Run("invalid names are plain errors", func(t *testing.T) {
		s := fresh(t)
		for _, c := range [][2]string{{"", "a"}, {svc, ""}, {svc, "a\x00b"}, {svc, "\xff"}} {
			if err := s.Set(ctx, c[0], c[1], []byte("v")); err == nil || errors.Is(err, oskeystore.ErrNotFound) {
				t.Fatalf("Set(%q,%q) = %v", c[0], c[1], err)
			}
			if _, err := s.Get(ctx, c[0], c[1]); err == nil || errors.Is(err, oskeystore.ErrNotFound) {
				t.Fatalf("Get(%q,%q) = %v", c[0], c[1], err)
			}
		}
	})
	t.Run("value limit", func(t *testing.T) {
		if opts.MaxValue <= 0 {
			t.Skip("store has no value limit")
		}
		s := fresh(t)
		must(t, s.Set(ctx, svc, "max", bytes.Repeat([]byte{'x'}, opts.MaxValue)))
		err := s.Set(ctx, svc, "over", bytes.Repeat([]byte{'x'}, opts.MaxValue+1))
		if !errors.Is(err, oskeystore.ErrTooLarge) {
			t.Fatalf("over the limit: %v", err)
		}
	})
	t.Run("readable", func(t *testing.T) {
		s := fresh(t)
		it := oskeystore.Item{Service: svc, Account: "r"}
		if err := oskeystore.Readable(ctx, s, it); !errors.Is(err, oskeystore.ErrNotFound) {
			t.Fatalf("missing: %v", err)
		}
		must(t, s.Set(ctx, svc, "r", []byte("v")))
		must(t, oskeystore.Readable(ctx, s, it))
	})
	t.Run("move and re-own", func(t *testing.T) {
		s := fresh(t)
		must(t, s.Set(ctx, svc, "old", []byte("v")))
		must(t, oskeystore.Move(ctx, s, oskeystore.Item{Service: svc, Account: "new"},
			oskeystore.Legacy{Store: s, Item: oskeystore.Item{Service: svc, Account: "old"}}))
		if _, err := s.Get(ctx, svc, "old"); !errors.Is(err, oskeystore.ErrNotFound) {
			t.Fatalf("legacy item left: %v", err)
		}
		must(t, oskeystore.Reown(ctx, s, oskeystore.Item{Service: svc, Account: "new"}))
		got, err := s.Get(ctx, svc, "new")
		must(t, err)
		if string(got) != "v" {
			t.Fatalf("after re-own %q", got)
		}
		n, err := oskeystore.ResumeReown(ctx, s)
		must(t, err)
		if n != 0 {
			t.Fatalf("ResumeReown finished %d, want 0", n)
		}
	})
	t.Run("cancelled context", func(t *testing.T) {
		s := fresh(t)
		c, cancel := context.WithCancel(ctx)
		cancel()
		if _, err := s.Get(c, svc, "a"); err == nil {
			t.Fatal("Get with a cancelled context succeeded")
		}
	})
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}
