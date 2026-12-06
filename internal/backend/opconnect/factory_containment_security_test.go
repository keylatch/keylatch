//go:build experimental

package opconnect_test

import (
	"context"
	"errors"
	"testing"

	"github.com/keylatch/keylatch/internal/backend"
	"github.com/keylatch/keylatch/internal/backend/dispatch"
	_ "github.com/keylatch/keylatch/internal/backend/opconnect" // trigger init()
	"github.com/keylatch/keylatch/internal/config"
)

// TestSecurityRegression_ConnectNeedsOptIn verifies the op-connect backend cannot be opened
// through dispatch (the path every CLI/API/MCP entry point uses) without the
// explicit opt-in, and that the opt-in names only it.
func TestSecurityRegression_ConnectNeedsOptIn(t *testing.T) {
	if _, ok := backend.Default.Get("op-connect"); !ok {
		t.Fatal("op-connect backend not registered; import side-effect missing")
	}
	open := func() error {
		_, err := dispatch.Open(context.Background(), config.Config{Backend: "op-connect"}, func(string) string { return "" })
		return err
	}

	t.Setenv(backend.AllowUnsupportedEnv, "")
	if err := open(); !errors.Is(err, backend.ErrUnsupportedBackend) {
		t.Errorf("without the opt-in: expected ErrUnsupportedBackend, got: %v", err)
	}

	t.Setenv(backend.AllowUnsupportedEnv, "doppler")
	if err := open(); !errors.Is(err, backend.ErrUnsupportedBackend) {
		t.Errorf("opt-in for another backend: expected ErrUnsupportedBackend, got: %v", err)
	}

	t.Setenv(backend.AllowUnsupportedEnv, "op-connect")
	if err := open(); errors.Is(err, backend.ErrUnsupportedBackend) {
		t.Errorf("with the opt-in the support gate must pass, got: %v", err)
	}
}
