package backendtest_test

import (
	"context"
	"strings"
	"testing"

	"github.com/keylatch/keylatch/internal/backend"
	"github.com/keylatch/keylatch/internal/backend/memory"
	"github.com/keylatch/keylatch/internal/backendtest"
)

// sharedMemory hands out views of one store, as a real service would.
type sharedMemory struct{ *memory.Backend }

func (sharedMemory) Close() error { return nil }

func TestRunLiveCompliance_AgainstMemory(t *testing.T) {
	t.Setenv("KEYLATCH_E2E_MEMTEST_ADDR", "mem://")
	store := memory.New()
	backendtest.RunLiveCompliance(t, backendtest.LiveConfig{
		ID:   "memtest",
		Env:  []string{"KEYLATCH_E2E_MEMTEST_ADDR"},
		Open: func(*testing.T) backend.Backend { return sharedMemory{store} },
	})
}

// Upper makes every path the run writes upper-case, for services that refuse
// lower-case names.
func TestRunLiveCompliance_UpperCasesPaths(t *testing.T) {
	t.Setenv("KEYLATCH_E2E_MEMUPPER_ADDR", "mem://")
	store := memory.New()
	backendtest.RunLiveCompliance(t, backendtest.LiveConfig{
		ID:    "memupper",
		Env:   []string{"KEYLATCH_E2E_MEMUPPER_ADDR"},
		Upper: true,
		Sep:   "_",
		Open: func(*testing.T) backend.Backend {
			return upperOnly{sharedMemory{store}, t}
		},
	})
}

type upperOnly struct {
	sharedMemory
	t *testing.T
}

func (u upperOnly) Set(ctx context.Context, p string, v []byte, m backend.Meta) error {
	if p != strings.ToUpper(p) {
		u.t.Errorf("path %q is not upper-case", p)
	}
	return u.sharedMemory.Set(ctx, p, v, m)
}

func TestRequiredEnvName(t *testing.T) {
	if got := backendtest.RequiredEnvName("aws-sm"); got != "KEYLATCH_E2E_AWS_SM_REQUIRED" {
		t.Errorf("RequiredEnvName = %q", got)
	}
}
