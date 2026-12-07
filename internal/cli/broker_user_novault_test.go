package cli

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/keylatch/keylatch/internal/config"
	"github.com/keylatch/keylatch/internal/llmcontext"
	"github.com/keylatch/keylatch/internal/paths"
	"github.com/keylatch/keylatch/internal/testutil"
)

// An account with no vault has nothing for adopt to move; one whose config
// lost its vault while its key files remain is refused, since adopt would
// shred keys of a store it never read.
func TestUserSource_NoVault(t *testing.T) {
	testutil.SetupHermeticConfig(t)
	testutil.ClearLLMSessionEnv(t)
	src := &userSource{cfg: config.Default(), env: llmcontext.DefaultLookup}
	items, err := src.Secrets(context.Background())
	if err != nil || len(items) != 0 {
		t.Fatalf("no vault: %v, %v; want nothing to move", items, err)
	}

	identity := paths.KeyringIdentityPath(llmcontext.DefaultLookup)
	if err := os.MkdirAll(filepath.Dir(identity), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(identity, []byte("key material"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := src.Secrets(context.Background()); err == nil {
		t.Fatal("adopt read no vault while the in-user key files remain")
	}
}
