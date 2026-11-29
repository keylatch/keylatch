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

// readOnlyMemory refuses writes the way a read-only service does.
type readOnlyMemory struct{ *memory.Backend }

func (readOnlyMemory) Set(context.Context, string, []byte, backend.Meta) error {
	return backend.ErrNotSupported
}

func (readOnlyMemory) Delete(context.Context, string) error { return backend.ErrNotSupported }

func TestRunLiveCompliance_ReadOnly(t *testing.T) {
	t.Setenv("KEYLATCH_E2E_ROTEST_ADDR", "mem://")
	store := memory.New()
	seeded := map[string]string{"seed/a": "alpha", "seed/b": "beta"}
	for p, v := range seeded {
		if err := store.Set(context.Background(), p, []byte(v), backend.Meta{}); err != nil {
			t.Fatal(err)
		}
	}
	opens := 0
	backendtest.RunLiveCompliance(t, backendtest.LiveConfig{
		ID:       "rotest",
		Env:      []string{"KEYLATCH_E2E_ROTEST_ADDR"},
		ReadOnly: true,
		Seeded:   seeded,
		Open: func(*testing.T) backend.Backend {
			opens++
			return readOnlyMemory{store}
		},
	})
	if opens == 0 {
		t.Error("Open was never called")
	}
}

// recordingMemory logs every path written, to check how the run names them.
type recordingMemory struct {
	sharedMemory
	paths *[]string
}

func (r recordingMemory) Set(ctx context.Context, p string, v []byte, m backend.Meta) error {
	*r.paths = append(*r.paths, p)
	return r.sharedMemory.Set(ctx, p, v, m)
}

func TestRunLiveCompliance_PathPrefixAndSep(t *testing.T) {
	t.Setenv("KEYLATCH_E2E_SEPTEST_ADDR", "mem://")
	store := memory.New()
	var paths []string
	// A subtest, so the run's cleanup has finished before the store is checked.
	t.Run("run", func(t *testing.T) {
		backendtest.RunLiveCompliance(t, backendtest.LiveConfig{
			ID:         "septest",
			Env:        []string{"KEYLATCH_E2E_SEPTEST_ADDR"},
			PathPrefix: "pre-",
			Sep:        "__",
			Open: func(*testing.T) backend.Backend {
				return recordingMemory{sharedMemory{store}, &paths}
			},
		})
	})
	if len(paths) == 0 {
		t.Fatal("no paths written")
	}
	for _, p := range paths {
		if !strings.HasPrefix(p, "pre-kltest") || !strings.Contains(p, "__") || strings.Contains(p, "/") {
			t.Errorf("path %q ignores PathPrefix or Sep", p)
		}
	}
	entries, err := store.List(context.Background(), "")
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Errorf("run left %d entries behind", len(entries))
	}
}

func TestRunLiveCompliance_SkipsWithoutEnv(t *testing.T) {
	t.Setenv("KEYLATCH_E2E_SKIPTEST_ADDR", "")
	t.Setenv(backendtest.RequiredEnvName("skiptest"), "")
	opened := false
	skipped := false
	t.Run("inner", func(t *testing.T) {
		defer func() { skipped = t.Skipped() }()
		backendtest.RunLiveCompliance(t, backendtest.LiveConfig{
			ID:   "skiptest",
			Env:  []string{"KEYLATCH_E2E_SKIPTEST_ADDR"},
			Open: func(*testing.T) backend.Backend { opened = true; return nil },
		})
	})
	if !skipped || opened {
		t.Errorf("skipped=%v opened=%v, want skipped without opening a backend", skipped, opened)
	}
}
