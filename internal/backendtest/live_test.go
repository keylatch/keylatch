package backendtest_test

import (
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

func TestRequiredEnvName(t *testing.T) {
	if got := backendtest.RequiredEnvName("aws-sm"); got != "KEYLATCH_E2E_AWS_SM_REQUIRED" {
		t.Errorf("RequiredEnvName = %q", got)
	}
}
