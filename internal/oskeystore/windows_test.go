//go:build windows

package oskeystore_test

import (
	"bytes"
	"context"
	"errors"
	"os"
	"testing"

	"github.com/keylatch/keylatch/internal/oskeystore"
	"github.com/keylatch/keylatch/internal/oskeystore/oskeystoretest"
)

func openCredentialManager(t *testing.T) oskeystore.Store {
	t.Helper()
	if os.Getenv("KEYLATCH_TEST_OS_KEYSTORE") != "1" {
		t.Skip("set KEYLATCH_TEST_OS_KEYSTORE=1 to run against Credential Manager")
	}
	s, err := oskeystore.Default()
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestCredentialManagerContract(t *testing.T) {
	oskeystoretest.RunContract(t, openCredentialManager, oskeystoretest.ContractOptions{MaxValue: 2560})
}

func TestCredentialManagerSizeLimit(t *testing.T) {
	s := openCredentialManager(t)
	ctx := context.Background()
	const svc = "dev.keylatch.test.size"
	t.Cleanup(func() { _ = s.Delete(ctx, svc, "ok") })
	if err := s.Set(ctx, svc, "ok", bytes.Repeat([]byte{'x'}, 2560)); err != nil {
		t.Fatal(err)
	}
	if err := s.Set(ctx, svc, "big", bytes.Repeat([]byte{'x'}, 2561)); !errors.Is(err, oskeystore.ErrTooLarge) {
		t.Fatalf("2561 bytes: %v", err)
	}
}

func TestCredentialManagerRejectsSlashInService(t *testing.T) {
	s := openCredentialManager(t)
	if err := s.Set(context.Background(), "a/b", "x", []byte("v")); err == nil {
		t.Fatal("service with a slash accepted")
	}
}
