//go:build experimental

package dispatch_test

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/keylatch/keylatch/internal/backend"
	"github.com/keylatch/keylatch/internal/backend/dispatch"
)

func TestSelect_UnsupportedBackendNeedsOptIn(t *testing.T) {
	dispatch.ClearCached()
	defer dispatch.ClearCached()
	t.Setenv(backend.AllowUnsupportedEnv, "")

	cfg := tempDirConfig(t)
	cfg.Backend = "doppler"
	_, err := dispatch.Select(context.Background(), cfg, fakeEnv(nil))
	if !errors.Is(err, backend.ErrUnsupportedBackend) {
		t.Fatalf("doppler without opt-in: got %v, want ErrUnsupportedBackend", err)
	}
	for _, want := range []string{`"doppler"`, "not supported", "bw, op", backend.AllowUnsupportedEnv} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error %q does not contain %q", err, want)
		}
	}
}
