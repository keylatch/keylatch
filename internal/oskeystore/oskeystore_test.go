package oskeystore_test

import (
	"context"
	"errors"
	"runtime"
	"testing"

	"github.com/keylatch/keylatch/internal/oskeystore"
	"github.com/keylatch/keylatch/internal/oskeystore/oskeystoretest"
)

var (
	ctx    = context.Background()
	legacy = oskeystore.Item{Service: oskeystore.LegacyServiceVaultKEK, Account: "vault-1"}
	target = oskeystore.Item{Service: oskeystore.ServiceVaultIdentity, Account: "vault-1"}
	// owned is an item the plain store may re-own and resume.
	owned = oskeystore.Item{Service: oskeystore.ServiceSecret, Account: "vault-1"}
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

func TestMoveReadBackMismatchRemovesNewTarget(t *testing.T) {
	_, l := seeded(t, "secret")
	dst := &mismatchStore{Fake: oskeystoretest.NewFake()}
	_ = oskeystore.Move(ctx, dst, target, l)
	if _, err := dst.Get(ctx, target.Service, target.Account); !errors.Is(err, oskeystore.ErrNotFound) {
		t.Fatalf("unverified target left: %v", err)
	}
}

func TestMoveReadBackMismatchKeepsExistingTarget(t *testing.T) {
	_, l := seeded(t, "secret")
	dst := &mismatchStore{Fake: oskeystoretest.NewFake()}
	_ = dst.Fake.Set(ctx, target.Service, target.Account, []byte("current"))
	if err := oskeystore.Move(ctx, dst, target, l); err == nil {
		t.Fatal("mismatch accepted")
	}
	if _, err := dst.Get(ctx, target.Service, target.Account); err != nil {
		t.Fatalf("existing target lost: %v", err)
	}
}

// dropStore accepts writes and forgets them while drop is set.
type dropStore struct {
	*oskeystoretest.Fake
	drop bool
}

func (d *dropStore) Set(ctx context.Context, svc, acct string, v []byte) error {
	if d.drop {
		return nil
	}
	return d.Fake.Set(ctx, svc, acct, v)
}

func TestMoveReadBackNotFoundIsNotReportedAsNotFound(t *testing.T) {
	f, l := seeded(t, "secret")
	d := &dropStore{Fake: f, drop: true}
	err := oskeystore.Move(ctx, d, target, l)
	if err == nil || errors.Is(err, oskeystore.ErrNotFound) {
		t.Fatalf("err = %v", err)
	}
	if _, err := oskeystore.GetOrMigrate(ctx, d, target, l); err == nil || errors.Is(err, oskeystore.ErrNotFound) {
		t.Fatalf("GetOrMigrate err = %v", err)
	}
	if _, err := f.Get(ctx, legacy.Service, legacy.Account); err != nil {
		t.Fatalf("legacy lost: %v", err)
	}
	d.drop = false
	got, err := oskeystore.GetOrMigrate(ctx, d, target, l)
	if err != nil || string(got) != "secret" {
		t.Fatalf("retry = %q, %v", got, err)
	}
}

func TestMoveReadBackFailureRemovesNewTarget(t *testing.T) {
	f, l := seeded(t, "secret")
	f.FailNext("get", nil)
	f.FailNext("get", errors.New("read failed"))
	if err := oskeystore.Move(ctx, f, target, l); err == nil {
		t.Fatal("read-back failure accepted")
	}
	if err := oskeystore.Readable(ctx, f, target); !errors.Is(err, oskeystore.ErrNotFound) {
		t.Fatalf("unverified target left: %v", err)
	}
	if got, err := oskeystore.GetOrMigrate(ctx, f, target, l); err != nil || string(got) != "secret" {
		t.Fatalf("retry = %q, %v", got, err)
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
		t.Fatalf("still foreign (Reown must delete, then create): %v", err)
	}
	if got, err := f.Get(ctx, target.Service, target.Account); err != nil || string(got) != "v" {
		t.Fatalf("value = %q, %v", got, err)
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
	_ = f.Set(ctx, owned.Service, owned.Account, []byte("v"))
	g := &failSecondSet{Fake: f}
	if err := oskeystore.Reown(ctx, g, owned); err == nil {
		t.Fatal("expected failure")
	}
	if _, err := f.Get(ctx, owned.Service, owned.Account); !errors.Is(err, oskeystore.ErrNotFound) {
		t.Fatalf("item should be gone mid-way: %v", err)
	}
	n, err := oskeystore.ResumeReown(ctx, f)
	if err != nil || n != 1 {
		t.Fatalf("resume = %d, %v", n, err)
	}
	got, err := f.Get(ctx, owned.Service, owned.Account)
	if err != nil || string(got) != "v" {
		t.Fatalf("restored %q, %v", got, err)
	}
	if n, _ := oskeystore.ResumeReown(ctx, f); n != 0 {
		t.Fatalf("second resume = %d", n)
	}
}

func TestResumeReownKeepsNewerItem(t *testing.T) {
	f := oskeystoretest.NewFake()
	_ = f.Set(ctx, "dev.keylatch.reown", owned.Service+"\n"+owned.Account, []byte("stale"))
	_ = f.Set(ctx, owned.Service, owned.Account, []byte("current"))
	n, err := oskeystore.ResumeReown(ctx, f)
	if err != nil || n != 1 {
		t.Fatalf("resume = %d, %v", n, err)
	}
	got, _ := f.Get(ctx, owned.Service, owned.Account)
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
	oskeystore.AllowOSKeystore(t)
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

func TestAbsentLegacySourceAnswersNotFoundEverywhere(t *testing.T) {
	s := oskeystore.DataProtectionLegacy()
	if s.Name() == "" {
		t.Fatal("empty name")
	}
	if err := s.Set(ctx, "a", "b", []byte("v")); !errors.Is(err, oskeystore.ErrNotFound) {
		t.Fatalf("Set: %v", err)
	}
	if err := s.Delete(ctx, "a", "b"); !errors.Is(err, oskeystore.ErrNotFound) {
		t.Fatalf("Delete: %v", err)
	}
	if _, err := s.List(ctx, "a"); !errors.Is(err, oskeystore.ErrNotFound) {
		t.Fatalf("List: %v", err)
	}
}

func TestUnavailableErrorWithoutReasonNamesTheSentinel(t *testing.T) {
	e := &oskeystore.UnavailableError{}
	if e.Error() != oskeystore.ErrUnavailable.Error() || !errors.Is(e, oskeystore.ErrUnavailable) {
		t.Fatalf("%q", e.Error())
	}
	if errors.Is(e, oskeystore.ErrDenied) {
		t.Fatal("matches an unrelated sentinel")
	}
}

func TestReownFailuresKeepTheValue(t *testing.T) {
	for _, op := range []string{"set", "delete"} {
		t.Run(op, func(t *testing.T) {
			f := oskeystoretest.NewFake()
			_ = f.Set(ctx, owned.Service, owned.Account, []byte("v"))
			f.FailNext(op, errors.New("boom"))
			if err := oskeystore.Reown(ctx, f, owned); err == nil {
				t.Fatal("expected failure")
			}
			got, err := f.Get(ctx, owned.Service, owned.Account)
			if err != nil || string(got) != "v" {
				t.Fatalf("item = %q, %v", got, err)
			}
		})
	}
	t.Run("read back differs", func(t *testing.T) {
		f := &mismatchStore{Fake: oskeystoretest.NewFake()}
		_ = f.Fake.Set(ctx, owned.Service, owned.Account, []byte("v"))
		if err := oskeystore.Reown(ctx, f, owned); err == nil {
			t.Fatal("mismatch accepted")
		}
	})
	t.Run("staging copy cannot be removed", func(t *testing.T) {
		f := oskeystoretest.NewFake()
		_ = f.Set(ctx, owned.Service, owned.Account, []byte("v"))
		g := &failNthDelete{Fake: f, n: 2}
		if err := oskeystore.Reown(ctx, g, owned); err == nil {
			t.Fatal("expected failure")
		}
		if n, err := oskeystore.ResumeReown(ctx, f); err != nil || n != 1 {
			t.Fatalf("resume = %d, %v", n, err)
		}
	})
}

type failNthDelete struct {
	*oskeystoretest.Fake
	n, calls int
}

func (s *failNthDelete) Delete(ctx context.Context, svc, acct string) error {
	s.calls++
	if s.calls == s.n {
		return errors.New("locked")
	}
	return s.Fake.Delete(ctx, svc, acct)
}

func TestResumeReownFailures(t *testing.T) {
	const staging = "dev.keylatch.reown"
	stage := owned.Service + "\n" + owned.Account

	f := oskeystoretest.NewFake()
	f.FailNext("list", errors.New("boom"))
	if _, err := oskeystore.ResumeReown(ctx, f); err == nil {
		t.Fatal("List failure swallowed")
	}

	f = oskeystoretest.NewFake()
	_ = f.Set(ctx, staging, "no-separator", []byte("v"))
	if n, err := oskeystore.ResumeReown(ctx, f); err != nil || n != 0 {
		t.Fatalf("stray entry: %d, %v", n, err)
	}

	f = oskeystoretest.NewFake()
	_ = f.Set(ctx, staging, stage, []byte("v"))
	f.FailNext("set", errors.New("boom"))
	n, err := oskeystore.ResumeReown(ctx, f)
	if err == nil || n != 0 {
		t.Fatalf("Set failure: %d, %v", n, err)
	}
	if _, err := f.Get(ctx, staging, stage); err != nil {
		t.Fatalf("staging copy lost: %v", err)
	}

	f = oskeystoretest.NewFake()
	_ = f.Set(ctx, staging, stage, []byte("v"))
	_ = f.Set(ctx, owned.Service, owned.Account, []byte("v"))
	f.FailNext("delete", errors.New("boom"))
	if n, err := oskeystore.ResumeReown(ctx, f); err == nil || n != 0 {
		t.Fatalf("Delete failure: %d, %v", n, err)
	}

	f = oskeystoretest.NewFake()
	_ = f.Set(ctx, staging, stage, []byte("v"))
	f.FailNext("get", errors.New("boom"))
	if n, err := oskeystore.ResumeReown(ctx, f); err == nil || n != 0 {
		t.Fatalf("Get failure: %d, %v", n, err)
	}
}

func TestGetOrMigrateReadsTheTargetOnceAfterAMove(t *testing.T) {
	f, l := seeded(t, "secret")
	got, err := oskeystore.GetOrMigrate(ctx, f, target, l)
	if err != nil || string(got) != "secret" {
		t.Fatalf("got %q, %v", got, err)
	}
	// One read of the old item, one read-back of the new one; no further read.
	if n := f.ValueReads(); n != 2 {
		t.Fatalf("value reads = %d, want 2", n)
	}
}

func TestGetOrMigrateReturnsTheCopyWhenTheOldItemStays(t *testing.T) {
	f, l := seeded(t, "secret")
	f.FailNext("delete", errors.New("locked"))
	got, err := oskeystore.GetOrMigrate(ctx, f, target, l)
	if err != nil || string(got) != "secret" {
		t.Fatalf("got %q, %v", got, err)
	}
}

func TestGetOrMigrateAskedOncePerMoveOnAPromptingStore(t *testing.T) {
	_, l := seeded(t, "secret")
	p := oskeystoretest.NewPromptFake()
	got, err := oskeystore.GetOrMigrate(ctx, p, target, l)
	if err != nil || string(got) != "secret" {
		t.Fatalf("got %q, %v", got, err)
	}
	if p.Prompts() != 1 {
		t.Fatalf("prompts = %d, want 1", p.Prompts())
	}
}

func TestGetOrMigrateDeniedReadBackKeepsLegacyAndReturnsNothing(t *testing.T) {
	f, l := seeded(t, "secret")
	p := oskeystoretest.NewPromptFake()
	p.DenyPrompts(true)
	got, err := oskeystore.GetOrMigrate(ctx, p, target, l)
	if !errors.Is(err, oskeystore.ErrDenied) || got != nil {
		t.Fatalf("got %q, %v", got, err)
	}
	if _, err := f.Get(ctx, legacy.Service, legacy.Account); err != nil {
		t.Fatalf("legacy lost: %v", err)
	}
	if accounts, _ := p.List(ctx, target.Service); len(accounts) != 0 {
		t.Fatalf("unverified copy kept: %v", accounts)
	}
}

func TestMoveFailedReadBackKeepsAnExistingTarget(t *testing.T) {
	f, l := seeded(t, "new")
	p := oskeystoretest.NewPromptFake()
	if err := p.Set(ctx, target.Service, target.Account, []byte("old")); err != nil {
		t.Fatal(err)
	}
	p.DenyPrompts(true)
	if err := oskeystore.Move(ctx, p, target, l); !errors.Is(err, oskeystore.ErrExists) {
		t.Fatalf("err = %v", err)
	}
	p.DenyPrompts(false)
	got, err := p.Get(ctx, target.Service, target.Account)
	if err != nil || string(got) != "old" {
		t.Fatalf("target = %q, %v", got, err)
	}
	if _, err := f.Get(ctx, legacy.Service, legacy.Account); err != nil {
		t.Fatalf("legacy lost: %v", err)
	}
}

func TestProtectionOf(t *testing.T) {
	f := oskeystoretest.NewFake()
	if got, err := oskeystore.ProtectionOf(ctx, plainStore{f}, target); err != nil || got != oskeystore.ProtectionUnknown {
		t.Fatalf("store that cannot tell: %q, %v", got, err)
	}
	_ = f.Set(ctx, target.Service, target.Account, []byte("v"))
	if got, err := oskeystore.ProtectionOf(ctx, f, target); err != nil || got != oskeystore.ProtectionDefault {
		t.Fatalf("plain item: %q, %v", got, err)
	}
	f.PromptOnRead(target)
	if got, _ := oskeystore.ProtectionOf(ctx, f, target); got != oskeystore.ProtectionPasswordOnRead {
		t.Fatalf("prompting item: %q", got)
	}
	f.SetProtection(target, oskeystore.ProtectionWeakened)
	if got, _ := oskeystore.ProtectionOf(ctx, f, target); got != oskeystore.ProtectionWeakened {
		t.Fatalf("set protection: %q", got)
	}
	if _, err := oskeystore.ProtectionOf(ctx, f, oskeystore.Item{Service: "x", Account: "y"}); !errors.Is(err, oskeystore.ErrNotFound) {
		t.Fatalf("missing item: %v", err)
	}
}

// plainStore hides the optional methods of the store it wraps.
type plainStore struct{ s oskeystore.Store }

func (p plainStore) Name() string { return p.s.Name() }
func (p plainStore) Get(c context.Context, svc, a string) ([]byte, error) {
	return p.s.Get(c, svc, a)
}
func (p plainStore) Set(c context.Context, svc, a string, v []byte) error {
	return p.s.Set(c, svc, a, v)
}
func (p plainStore) Delete(c context.Context, svc, a string) error        { return p.s.Delete(c, svc, a) }
func (p plainStore) List(c context.Context, svc string) ([]string, error) { return p.s.List(c, svc) }

func TestPasswordPromptStoreExistsOnlyOnMacOS(t *testing.T) {
	oskeystore.AllowOSKeystore(t)
	s, err := oskeystore.PasswordPromptStore()
	if runtime.GOOS == "darwin" && err == nil {
		if s == nil {
			t.Fatal("nil store")
		}
		return
	}
	var u *oskeystore.UnavailableError
	if !errors.As(err, &u) || !errors.Is(err, oskeystore.ErrUnavailable) || u.Reason == "" {
		t.Fatalf("err = %#v", err)
	}
}

// An interrupted re-own of the protected identity, then a resume through the plain view, must never
// leave a default-access item: the plain view leaves the row for the password-on-read view.
func TestInterruptedProtectedReownIsNeverResumedThroughThePlainStore(t *testing.T) {
	plain, prompt := oskeystoretest.NewPair()
	item := oskeystore.Item{Service: oskeystore.ServiceProtectedVaultIdentity, Account: "vault-0123456789abcdef"}
	if err := prompt.Set(ctx, item.Service, item.Account, []byte("v")); err != nil {
		t.Fatal(err)
	}
	g := &failSecondSet{Fake: prompt}
	if err := oskeystore.Reown(ctx, g, item); err == nil {
		t.Fatal("expected the interruption")
	}
	if _, err := plain.Get(ctx, item.Service, item.Account); !errors.Is(err, oskeystore.ErrNotFound) {
		t.Fatalf("item should be gone mid-way: %v", err)
	}

	if n, err := oskeystore.ResumeReown(ctx, plain); err != nil || n != 0 {
		t.Fatalf("plain resume = %d, %v", n, err)
	}
	if _, err := plain.Get(ctx, item.Service, item.Account); !errors.Is(err, oskeystore.ErrNotFound) {
		t.Fatalf("plain resume re-created the identity: %v", err)
	}

	if n, err := oskeystore.ResumeReown(ctx, prompt); err != nil || n != 1 {
		t.Fatalf("protected resume = %d, %v", n, err)
	}
	if p, err := oskeystore.ProtectionOf(ctx, plain, item); err != nil || p != oskeystore.ProtectionPasswordOnRead {
		t.Fatalf("protection after resume = %q, %v", p, err)
	}
	if left, _ := plain.List(ctx, oskeystore.ReownService); len(left) != 0 {
		t.Fatalf("staging left: %v", left)
	}
}

func TestPlainStoreRefusesTheProtectedIdentityAndCannotReownIt(t *testing.T) {
	plain, prompt := oskeystoretest.NewPair()
	item := oskeystore.Item{Service: oskeystore.ServiceProtectedVaultIdentity, Account: "vault-0123456789abcdef"}
	if err := plain.Set(ctx, item.Service, item.Account, []byte("v")); err == nil {
		t.Fatal("plain Set created the protected identity")
	}
	if err := prompt.Set(ctx, item.Service, item.Account, []byte("v")); err != nil {
		t.Fatal(err)
	}
	if err := oskeystore.Reown(ctx, plain, item); err == nil {
		t.Fatal("plain Reown accepted the protected identity")
	}
	if got, err := prompt.Get(ctx, item.Service, item.Account); err != nil || string(got) != "v" {
		t.Fatalf("value after refused reown: %q, %v", got, err)
	}
	if left, _ := plain.List(ctx, oskeystore.ReownService); len(left) != 0 {
		t.Fatalf("staging left: %v", left)
	}
}

func TestReownOfTheProtectedIdentityReplacesAStaleStagingRow(t *testing.T) {
	_, prompt := oskeystoretest.NewPair()
	item := oskeystore.Item{Service: oskeystore.ServiceProtectedVaultIdentity, Account: "vault-0123456789abcdef"}
	_ = prompt.Set(ctx, item.Service, item.Account, []byte("v"))
	_ = prompt.Set(ctx, oskeystore.ReownService, item.Service+"\n"+item.Account, []byte("older"))
	if err := oskeystore.Reown(ctx, prompt, item); err != nil {
		t.Fatal(err)
	}
	if got, _ := prompt.Get(ctx, item.Service, item.Account); string(got) != "v" {
		t.Fatalf("value = %q", got)
	}
	if left, _ := prompt.List(ctx, oskeystore.ReownService); len(left) != 0 {
		t.Fatalf("staging left: %v", left)
	}
}

func TestResumeReownIgnoresPlantedStagingRows(t *testing.T) {
	plain, prompt := oskeystoretest.NewPair()
	stage := func(service, account string) {
		_ = plain.Set(ctx, oskeystore.ReownService, service+"\n"+account, []byte("planted"))
	}
	stage("com.example.other", "x")
	stage(oskeystore.ServiceFileKEK, "not-default")
	stage(oskeystore.ServiceProtectedVaultIdentity, "vault-0123456789abcdef")
	stage(oskeystore.ReownService, "nested")
	if n, err := oskeystore.ResumeReown(ctx, plain); err != nil || n != 0 {
		t.Fatalf("plain resume = %d, %v", n, err)
	}
	stage(oskeystore.ServiceProtectedVaultIdentity, "not-a-vault-account")
	stage(oskeystore.ServiceSecret, "s")
	if n, err := oskeystore.ResumeReown(ctx, prompt); err != nil || n != 1 {
		t.Fatalf("protected resume = %d, %v", n, err)
	}
	for _, it := range []oskeystore.Item{
		{Service: "com.example.other", Account: "x"},
		{Service: oskeystore.ServiceFileKEK, Account: "not-default"},
		{Service: oskeystore.ServiceProtectedVaultIdentity, Account: "not-a-vault-account"},
		{Service: oskeystore.ServiceSecret, Account: "s"},
	} {
		if _, err := plain.Get(ctx, it.Service, it.Account); !errors.Is(err, oskeystore.ErrNotFound) {
			t.Fatalf("created %v: %v", it, err)
		}
	}
}

func TestResumeReownRestoresAllowedServices(t *testing.T) {
	plain, _ := oskeystoretest.NewPair()
	for _, it := range []oskeystore.Item{
		{Service: oskeystore.ServiceSecret, Account: "a"},
		{Service: oskeystore.ServiceFileKEK, Account: oskeystore.FileKEKAccount},
		{Service: oskeystore.ServiceGatewayCredential, Account: "g"},
	} {
		_ = plain.Set(ctx, oskeystore.ReownService, it.Service+"\n"+it.Account, []byte("v"))
	}
	if n, err := oskeystore.ResumeReown(ctx, plain); err != nil || n != 3 {
		t.Fatalf("resume = %d, %v", n, err)
	}
}

func TestGetOrMigrateKeptReportsALeftBehindCopy(t *testing.T) {
	f, l := seeded(t, "secret")
	k := &failNthDelete{Fake: f, n: 1}
	l.Store = k
	got, kept, err := oskeystore.GetOrMigrateKept(ctx, f, target, l)
	if err != nil || string(got) != "secret" || !errors.Is(kept, oskeystore.ErrLegacyKept) {
		t.Fatalf("got %q, kept %v, err %v", got, kept, err)
	}
	got, kept, err = oskeystore.GetOrMigrateKept(ctx, f, target, l)
	if err != nil || string(got) != "secret" || kept != nil {
		t.Fatalf("second read: %q, kept %v, err %v", got, kept, err)
	}
}

func TestIsVaultIdentityAccount(t *testing.T) {
	for acct, want := range map[string]bool{
		"vault-0123456789abcdef": true, "vault-0123456789ABCDEF": false, "vault-1": false, "default": false, "": false,
	} {
		if oskeystore.IsVaultIdentityAccount(acct) != want {
			t.Fatalf("%q: want %v", acct, want)
		}
	}
}

func TestReownVerifiedChecksTheValueItReads(t *testing.T) {
	ctx := context.Background()
	_, prompt := oskeystoretest.NewPair()
	item := oskeystore.Item{Service: oskeystore.ServiceProtectedVaultIdentity, Account: "vault-0000000000000001"}
	if err := prompt.Set(ctx, item.Service, item.Account, []byte("first")); err != nil {
		t.Fatal(err)
	}
	reads := prompt.ValueReads()
	boom := errors.New("not this one")
	err := oskeystore.ReownVerified(ctx, prompt, item, func(_ oskeystore.Item, v []byte) error {
		if string(v) != "first" {
			t.Fatalf("verify saw %q", v)
		}
		return boom
	})
	if !errors.Is(err, boom) {
		t.Fatalf("err = %v", err)
	}
	if prompt.ValueReads() != reads+1 {
		t.Fatalf("the item was read %d times, want once", prompt.ValueReads()-reads)
	}
	if left, _ := prompt.List(ctx, oskeystore.ReownService); len(left) != 0 {
		t.Fatalf("a rejected value left a staging copy: %v", left)
	}
}

func TestDeleteIfUnchangedDeletesOnlyTheCheckedValue(t *testing.T) {
	ctx := context.Background()
	f := oskeystoretest.NewFake()
	item := oskeystore.Item{Service: "dev.keylatch.test", Account: "a"}
	_ = f.Set(ctx, item.Service, item.Account, []byte("new"))
	if err := oskeystore.DeleteIfUnchanged(ctx, f, item, []byte("old")); !errors.Is(err, oskeystore.ErrChanged) {
		t.Fatalf("err = %v", err)
	}
	if _, err := f.Get(ctx, item.Service, item.Account); err != nil {
		t.Fatalf("a changed item was deleted: %v", err)
	}
	if err := oskeystore.DeleteIfUnchanged(ctx, f, item, []byte("new")); err != nil {
		t.Fatal(err)
	}
	if err := oskeystore.DeleteIfUnchanged(ctx, f, item, []byte("new")); !errors.Is(err, oskeystore.ErrNotFound) {
		t.Fatalf("err = %v", err)
	}
}

func TestResumeReownVerifiedDropsOrKeepsAStagedCopy(t *testing.T) {
	ctx := context.Background()
	item := oskeystore.Item{Service: oskeystore.ServiceProtectedVaultIdentity, Account: "vault-0000000000000001"}
	for name, tc := range map[string]struct {
		verify          oskeystore.Verify
		done, dropped   int
		kept, rowsAfter int
	}{
		"allowed":  {verify: func(oskeystore.Item, []byte) error { return nil }, done: 1},
		"rejected": {verify: func(oskeystore.Item, []byte) error { return oskeystore.ErrRejected }, dropped: 1},
		"unknown":  {verify: func(oskeystore.Item, []byte) error { return errors.New("no keyring") }, kept: 1, rowsAfter: 1},
	} {
		t.Run(name, func(t *testing.T) {
			plain, prompt := oskeystoretest.NewPair()
			_ = plain.Set(ctx, oskeystore.ReownService, item.Service+"\n"+item.Account, []byte("staged"))
			res, err := oskeystore.ResumeReownVerified(ctx, prompt, tc.verify)
			if err != nil {
				t.Fatal(err)
			}
			if res.Done != tc.done || len(res.Dropped) != tc.dropped || len(res.Kept) != tc.kept {
				t.Fatalf("%+v", res)
			}
			_, getErr := prompt.Get(ctx, item.Service, item.Account)
			if (getErr == nil) != (tc.done == 1) {
				t.Fatalf("item written = %v", getErr == nil)
			}
			if rows, _ := plain.List(ctx, oskeystore.ReownService); len(rows) != tc.rowsAfter {
				t.Fatalf("staging rows = %v", rows)
			}
		})
	}
}
