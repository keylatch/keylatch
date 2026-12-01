package oskeystore_test

import (
	"context"
	"errors"
	"testing"

	"github.com/keylatch/keylatch/internal/oskeystore"
	"github.com/keylatch/keylatch/internal/oskeystore/oskeystoretest"
)

var (
	ctx    = context.Background()
	legacy = oskeystore.Item{Service: oskeystore.LegacyServiceVaultKEK, Account: "vault-1"}
	target = oskeystore.Item{Service: oskeystore.ServiceVaultIdentity, Account: "vault-1"}
)

func seeded(t *testing.T, v string) (*oskeystoretest.Fake, oskeystore.Legacy) {
	t.Helper()
	f := oskeystoretest.NewFake()
	if err := f.Set(ctx, legacy.Service, legacy.Account, []byte(v)); err != nil {
		t.Fatal(err)
	}
	return f, oskeystore.Legacy{Store: f, Item: legacy}
}

func TestMoveCopiesAndDeletesLegacy(t *testing.T) {
	f, l := seeded(t, "secret")
	if err := oskeystore.Move(ctx, f, target, l); err != nil {
		t.Fatal(err)
	}
	got, err := f.Get(ctx, target.Service, target.Account)
	if err != nil || string(got) != "secret" {
		t.Fatalf("target = %q, %v", got, err)
	}
	if _, err := f.Get(ctx, legacy.Service, legacy.Account); !errors.Is(err, oskeystore.ErrNotFound) {
		t.Fatalf("legacy left: %v", err)
	}
}

func TestMoveFailedCopyKeepsLegacy(t *testing.T) {
	f, l := seeded(t, "secret")
	boom := errors.New("boom")
	f.FailNext("set", boom)
	if err := oskeystore.Move(ctx, f, target, l); !errors.Is(err, boom) {
		t.Fatalf("err = %v", err)
	}
	if _, err := f.Get(ctx, legacy.Service, legacy.Account); err != nil {
		t.Fatalf("legacy lost: %v", err)
	}
}

// mismatchStore stores a different value than it was given.
type mismatchStore struct{ *oskeystoretest.Fake }

func (m *mismatchStore) Set(ctx context.Context, svc, acct string, v []byte) error {
	return m.Fake.Set(ctx, svc, acct, append([]byte("x"), v...))
}

func TestMoveReadBackMismatchKeepsLegacy(t *testing.T) {
	f, l := seeded(t, "secret")
	dst := &mismatchStore{Fake: oskeystoretest.NewFake()}
	if err := oskeystore.Move(ctx, dst, target, l); err == nil {
		t.Fatal("mismatch accepted")
	}
	if _, err := f.Get(ctx, legacy.Service, legacy.Account); err != nil {
		t.Fatalf("legacy lost: %v", err)
	}
}

func TestMoveDeleteFailureReturnsErrLegacyKept(t *testing.T) {
	f, l := seeded(t, "secret")
	f.FailNext("delete", errors.New("locked"))
	err := oskeystore.Move(ctx, f, target, l)
	if !errors.Is(err, oskeystore.ErrLegacyKept) {
		t.Fatalf("err = %v", err)
	}
	if _, err := f.Get(ctx, target.Service, target.Account); err != nil {
		t.Fatalf("target missing: %v", err)
	}
}

func TestMoveSameItemIsNoop(t *testing.T) {
	f := oskeystoretest.NewFake()
	_ = f.Set(ctx, target.Service, target.Account, []byte("v"))
	if err := oskeystore.Move(ctx, f, target, oskeystore.Legacy{Store: f, Item: target}); err != nil {
		t.Fatal(err)
	}
	if _, err := f.Get(ctx, target.Service, target.Account); err != nil {
		t.Fatal(err)
	}
}

func TestGetOrMigrate(t *testing.T) {
	t.Run("existing item wins and legacy is untouched", func(t *testing.T) {
		f, l := seeded(t, "old")
		_ = f.Set(ctx, target.Service, target.Account, []byte("new"))
		got, err := oskeystore.GetOrMigrate(ctx, f, target, l)
		if err != nil || string(got) != "new" {
			t.Fatalf("%q, %v", got, err)
		}
		if _, err := f.Get(ctx, legacy.Service, legacy.Account); err != nil {
			t.Fatal("legacy removed")
		}
	})
	t.Run("moves the first legacy that exists", func(t *testing.T) {
		f, l := seeded(t, "old")
		missing := oskeystore.Legacy{Store: f, Item: oskeystore.Item{Service: "nope", Account: "x"}}
		got, err := oskeystore.GetOrMigrate(ctx, f, target, missing, l)
		if err != nil || string(got) != "old" {
			t.Fatalf("%q, %v", got, err)
		}
	})
	t.Run("kept legacy is not a read error", func(t *testing.T) {
		f, l := seeded(t, "old")
		f.FailNext("delete", errors.New("locked"))
		got, err := oskeystore.GetOrMigrate(ctx, f, target, l)
		if err != nil || string(got) != "old" {
			t.Fatalf("%q, %v", got, err)
		}
	})
	t.Run("nothing anywhere", func(t *testing.T) {
		f := oskeystoretest.NewFake()
		if _, err := oskeystore.GetOrMigrate(ctx, f, target, oskeystore.Legacy{Store: f, Item: legacy}); !errors.Is(err, oskeystore.ErrNotFound) {
			t.Fatalf("err = %v", err)
		}
	})
	t.Run("denied legacy stops the read", func(t *testing.T) {
		f, l := seeded(t, "old")
		f.Foreign(legacy)
		if _, err := oskeystore.GetOrMigrate(ctx, f, target, l); !errors.Is(err, oskeystore.ErrDenied) {
			t.Fatalf("err = %v", err)
		}
	})
}

func TestReown(t *testing.T) {
	f := oskeystoretest.NewFake()
	_ = f.Set(ctx, target.Service, target.Account, []byte("v"))
	f.Foreign(target)
	if err := oskeystore.Reown(ctx, f, target); !errors.Is(err, oskeystore.ErrDenied) {
		t.Fatalf("without approval: %v", err)
	}
	f.ApprovePrompts(true)
	if err := oskeystore.Reown(ctx, f, target); err != nil {
		t.Fatal(err)
	}
	if err := oskeystore.Readable(ctx, f, target); err != nil {
		t.Fatalf("still foreign: %v", err)
	}
	if accts, _ := f.List(ctx, "dev.keylatch.reown"); len(accts) != 0 {
		t.Fatalf("staging left: %q", accts)
	}
}

// failSecondSet fails the re-create that follows the staging write.
type failSecondSet struct {
	*oskeystoretest.Fake
	sets int
}

func (s *failSecondSet) Set(ctx context.Context, svc, acct string, v []byte) error {
	s.sets++
	if s.sets == 2 {
		return errors.New("interrupted")
	}
	return s.Fake.Set(ctx, svc, acct, v)
}

func TestReownInterruptedAfterDeleteResumes(t *testing.T) {
	f := oskeystoretest.NewFake()
	_ = f.Set(ctx, target.Service, target.Account, []byte("v"))
	g := &failSecondSet{Fake: f}
	if err := oskeystore.Reown(ctx, g, target); err == nil {
		t.Fatal("expected failure")
	}
	if _, err := f.Get(ctx, target.Service, target.Account); !errors.Is(err, oskeystore.ErrNotFound) {
		t.Fatalf("item should be gone mid-way: %v", err)
	}
	n, err := oskeystore.ResumeReown(ctx, f)
	if err != nil || n != 1 {
		t.Fatalf("resume = %d, %v", n, err)
	}
	got, err := f.Get(ctx, target.Service, target.Account)
	if err != nil || string(got) != "v" {
		t.Fatalf("restored %q, %v", got, err)
	}
	if n, _ := oskeystore.ResumeReown(ctx, f); n != 0 {
		t.Fatalf("second resume = %d", n)
	}
}

func TestResumeReownKeepsNewerItem(t *testing.T) {
	f := oskeystoretest.NewFake()
	_ = f.Set(ctx, "dev.keylatch.reown", target.Service+"\n"+target.Account, []byte("stale"))
	_ = f.Set(ctx, target.Service, target.Account, []byte("current"))
	n, err := oskeystore.ResumeReown(ctx, f)
	if err != nil || n != 1 {
		t.Fatalf("resume = %d, %v", n, err)
	}
	got, _ := f.Get(ctx, target.Service, target.Account)
	if string(got) != "current" {
		t.Fatalf("item = %q", got)
	}
}

func TestReadableFallsBackToGet(t *testing.T) {
	f := oskeystoretest.NewFake()
	plain := struct{ oskeystore.Store }{f}
	if err := oskeystore.Readable(ctx, plain, target); !errors.Is(err, oskeystore.ErrNotFound) {
		t.Fatalf("err = %v", err)
	}
	_ = f.Set(ctx, target.Service, target.Account, []byte("v"))
	if err := oskeystore.Readable(ctx, plain, target); err != nil {
		t.Fatal(err)
	}
}

func TestProbeReportsUnavailableReason(t *testing.T) {
	f := oskeystoretest.NewFake()
	if err := oskeystore.Probe(ctx, f); err != nil {
		t.Fatal(err)
	}
	f.FailNext("list", oskeystore.ErrUnavailable)
	err := oskeystore.Probe(ctx, f)
	var u *oskeystore.UnavailableError
	if !errors.As(err, &u) || !errors.Is(err, oskeystore.ErrUnavailable) {
		t.Fatalf("err = %#v", err)
	}
	if u.Reason == "" || u.Error() != u.Reason {
		t.Fatalf("reason = %q", u.Reason)
	}
	f.FailNext("list", &oskeystore.UnavailableError{Reason: "no Secret Service on the session bus"})
	if got := oskeystore.Probe(ctx, f); got == nil || got.Error() != "no Secret Service on the session bus" {
		t.Fatalf("got %v", got)
	}
	f.FailNext("list", oskeystore.ErrDenied)
	if err := oskeystore.Probe(ctx, f); !errors.Is(err, oskeystore.ErrDenied) {
		t.Fatalf("err = %v", err)
	}
}

func TestDefaultUnavailableIsUnavailableError(t *testing.T) {
	s, err := oskeystore.Default()
	if err == nil {
		if s == nil {
			t.Fatal("nil store without error")
		}
		return
	}
	var u *oskeystore.UnavailableError
	if !errors.As(err, &u) || !errors.Is(err, oskeystore.ErrUnavailable) || u.Reason == "" {
		t.Fatalf("err = %#v", err)
	}
}

func TestDataProtectionLegacyAndSigningOffMac(t *testing.T) {
	s := oskeystore.DataProtectionLegacy()
	if _, err := s.Get(ctx, "a", "b"); !errors.Is(err, oskeystore.ErrNotFound) {
		t.Fatalf("err = %v", err)
	}
	if k := oskeystore.CodeSigning().Kind; k == "" {
		t.Fatal("empty signing kind")
	}
}
