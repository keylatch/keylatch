package bootstrap_test

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/keylatch/keylatch/internal/backend"
	"github.com/keylatch/keylatch/internal/bootstrap"
	"github.com/keylatch/keylatch/internal/config"
	"github.com/keylatch/keylatch/internal/testutil"
)

func TestRun_CanonicalizesBackendAlias(t *testing.T) {
	t.Setenv(backend.AllowUnsupportedEnv, "aws-sm")
	dir := t.TempDir()
	env := func(k string) string {
		if k == "KEYLATCH_CONFIG_DIR" {
			return dir
		}
		return ""
	}

	_, err := bootstrap.Run(context.Background(), bootstrap.Options{
		IdentityStore: testutil.NewMemoryIdentityStore(),
		Backend:       "awssm",
		Env:           env,
	})
	if err != nil {
		t.Fatalf("bootstrap awssm alias: %v", err)
	}

	cfg, err := config.Load(filepath.Join(dir, "config.json"))
	if err != nil {
		t.Fatalf("load config: %v", err)
	}
	if cfg.Backend != "aws-sm" {
		t.Fatalf("backend = %q, want aws-sm", cfg.Backend)
	}
	// The gateway signing key and the audit keys live in the keyring, so an
	// external backend gets one too.
	if _, err := os.Stat(filepath.Join(dir, "keyring", "keyring.json")); err != nil {
		t.Fatalf("external backend bootstrap should create the keyring: %v", err)
	}
}

func TestRun_ExternalBackendWithoutKeyProtectionWarns(t *testing.T) {
	t.Setenv(backend.AllowUnsupportedEnv, "aws-sm")
	dir := t.TempDir()
	env := func(k string) string {
		if k == "KEYLATCH_CONFIG_DIR" {
			return dir
		}
		return ""
	}

	plan, err := bootstrap.Run(context.Background(), bootstrap.Options{
		IdentityStore: testutil.NewMemoryIdentityStore(),
		Backend:       "aws-sm",
		KEKMode:       bootstrap.KEKModePassphrase, // no terminal: Passphrase is nil
		Env:           env,
	})
	if err != nil {
		t.Fatalf("an external backend must not fail setup over the keyring: %v", err)
	}
	found := false
	for _, w := range plan.Warnings {
		if strings.Contains(w, "keyring not created") {
			found = true
		}
	}
	if !found {
		t.Fatalf("want a keyring warning, got %q", plan.Warnings)
	}
}
