package oskeystoretest_test

import (
	"context"
	"errors"
	"testing"

	"github.com/keylatch/keylatch/internal/oskeystore"
	"github.com/keylatch/keylatch/internal/oskeystore/oskeystoretest"
)

func TestFakeContract(t *testing.T) {
	oskeystoretest.RunContract(t, func(*testing.T) oskeystore.Store { return oskeystoretest.NewFake() }, oskeystoretest.ContractOptions{})
}

func TestFakeContractWithLimit(t *testing.T) {
	oskeystoretest.RunContract(t, func(*testing.T) oskeystore.Store {
		f := oskeystoretest.NewFake()
		f.MaxValue = 2560
		return f
	}, oskeystoretest.ContractOptions{MaxValue: 2560})
}

func TestFakeForeignAndFailNext(t *testing.T) {
	ctx := context.Background()
	f := oskeystoretest.NewFake()
	it := oskeystore.Item{Service: "s", Account: "a"}
	if err := f.Set(ctx, "s", "a", []byte("v")); err != nil {
		t.Fatal(err)
	}
	f.Foreign(it)
	if _, err := f.Get(ctx, "s", "a"); !errors.Is(err, oskeystore.ErrDenied) {
		t.Fatalf("Get foreign: %v", err)
	}
	if err := f.Readable(ctx, "s", "a"); !errors.Is(err, oskeystore.ErrDenied) {
		t.Fatalf("Readable foreign: %v", err)
	}
	f.ApprovePrompts(true)
	if _, err := f.Get(ctx, "s", "a"); err != nil {
		t.Fatal(err)
	}
	if f.ValueReads() != 1 {
		t.Fatalf("ValueReads = %d", f.ValueReads())
	}
	boom := errors.New("boom")
	f.FailNext("list", boom)
	if _, err := f.List(ctx, "s"); !errors.Is(err, boom) {
		t.Fatalf("List: %v", err)
	}
	if _, err := f.List(ctx, "s"); err != nil {
		t.Fatalf("FailNext fired twice: %v", err)
	}
}

func TestFakeSetKeepsForeignUntilDeleted(t *testing.T) {
	ctx := context.Background()
	f := oskeystoretest.NewFake()
	it := oskeystore.Item{Service: "s", Account: "a"}
	_ = f.Set(ctx, "s", "a", []byte("v"))
	f.Foreign(it)
	if err := f.Set(ctx, "s", "a", []byte("w")); err != nil {
		t.Fatal(err)
	}
	if err := f.Readable(ctx, "s", "a"); !errors.Is(err, oskeystore.ErrDenied) {
		t.Fatalf("Set over a foreign item made it ours: %v", err)
	}
	if err := f.Delete(ctx, "s", "a"); err != nil {
		t.Fatal(err)
	}
	if err := f.Set(ctx, "s", "a", []byte("w")); err != nil {
		t.Fatal(err)
	}
	if err := f.Readable(ctx, "s", "a"); err != nil {
		t.Fatalf("recreated item still foreign: %v", err)
	}
}

func TestPromptFakeAsksOnEveryGetAndRefusesToOverwrite(t *testing.T) {
	ctx := context.Background()
	f := oskeystoretest.NewPromptFake()
	it := oskeystore.Item{Service: "s", Account: "a"}
	if err := f.Set(ctx, "s", "a", []byte("v")); err != nil {
		t.Fatal(err)
	}
	if err := f.Readable(ctx, "s", "a"); !errors.Is(err, oskeystore.ErrDenied) {
		t.Fatalf("Readable: %v", err)
	}
	for range 2 {
		if _, err := f.Get(ctx, "s", "a"); err != nil {
			t.Fatal(err)
		}
	}
	if f.Prompts() != 2 {
		t.Fatalf("Prompts = %d", f.Prompts())
	}
	f.DenyPrompts(true)
	if _, err := f.Get(ctx, "s", "a"); !errors.Is(err, oskeystore.ErrDenied) {
		t.Fatalf("denied Get: %v", err)
	}
	if f.Prompts() != 3 || f.ValueReads() != 2 {
		t.Fatalf("Prompts = %d, ValueReads = %d", f.Prompts(), f.ValueReads())
	}
	f.Foreign(it)
	f.SetProtection(it, oskeystore.ProtectionWeakened)
	if err := f.Set(ctx, "s", "a", []byte("w")); !errors.Is(err, oskeystore.ErrExists) {
		t.Fatalf("Set over an item: %v", err)
	}
	if err := f.Delete(ctx, "s", "a"); err != nil {
		t.Fatal(err)
	}
	if err := f.Set(ctx, "s", "a", []byte("w")); err != nil {
		t.Fatal(err)
	}
	if p, _ := f.Protection(ctx, "s", "a"); p != oskeystore.ProtectionPasswordOnRead {
		t.Fatalf("Set did not replace the item: %q", p)
	}
	if err := f.Delete(ctx, "s", "a"); err != nil {
		t.Fatal(err)
	}
	if _, err := f.Protection(ctx, "s", "a"); !errors.Is(err, oskeystore.ErrNotFound) {
		t.Fatalf("Protection after Delete: %v", err)
	}
	if _, err := f.Protection(ctx, "", "a"); err == nil {
		t.Fatal("empty service accepted")
	}
}
