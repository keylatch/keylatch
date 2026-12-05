package backendtest

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/keylatch/keylatch/internal/backend"
)

// LiveConfig describes a live compliance run against a real or emulated
// service. It is the bar a backend must clear before the support manifest
// lists it as Supported.
type LiveConfig struct {
	// ID is the backend registry ID, e.g. "vault" or "aws-sm".
	ID string
	// Env names the variables the run needs. When any is empty the run is
	// skipped, unless RequiredEnv() is "1": then it fails, so a CI job whose
	// service did not start cannot pass by skipping.
	Env []string
	// Open builds a backend against the service. It is called once per subtest.
	Open func(t *testing.T) backend.Backend
	// ReadOnly marks a backend that refuses writes. Seeded must then hold
	// values the service already has, path -> value.
	ReadOnly bool
	Seeded   map[string]string
	// PathPrefix is prepended to every path the run writes, before the random
	// run ID. Use it where the service restricts names (e.g. no "/").
	PathPrefix string
	// Sep joins path segments; "/" when empty.
	Sep string
	// Upper upper-cases every path, for services that only accept upper-case names.
	Upper bool
}

// RequiredEnvName is the variable that turns a skip into a failure for id.
func RequiredEnvName(id string) string {
	return "KEYLATCH_E2E_" + strings.ToUpper(strings.ReplaceAll(id, "-", "_")) + "_REQUIRED"
}

// RunLiveCompliance runs the live suite. Every path it writes carries a random
// run ID and is deleted at the end, so runs against a shared service do not
// collide or leave data behind.
func RunLiveCompliance(t *testing.T, cfg LiveConfig) {
	t.Helper()
	for _, name := range cfg.Env {
		if os.Getenv(name) == "" {
			if os.Getenv(RequiredEnvName(cfg.ID)) == "1" {
				t.Fatalf("%s is required by %s=1", name, RequiredEnvName(cfg.ID))
			}
			t.Skipf("set %s to run the %s live suite against a disposable service", name, cfg.ID)
		}
	}
	sep := cfg.Sep
	if sep == "" {
		sep = "/"
	}
	run := cfg.PathPrefix + "kltest" + randomHex(t, 6)
	path := func(parts ...string) string {
		p := run + sep + strings.Join(parts, sep)
		if cfg.Upper {
			p = strings.ToUpper(p)
		}
		return p
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	t.Cleanup(cancel)

	var written []string
	t.Cleanup(func() {
		if len(written) == 0 {
			return
		}
		b := cfg.Open(t)
		defer b.Close() //nolint:errcheck
		for _, p := range written {
			_ = b.Delete(context.Background(), p)
		}
	})
	set := func(t *testing.T, b backend.Backend, p string, v []byte) {
		t.Helper()
		written = append(written, p)
		if err := b.Set(ctx, p, v, backend.Meta{Path: p, Backend: b.Name(), Version: 1}); err != nil {
			t.Fatalf("Set %q: %v", p, err)
		}
	}
	get := func(t *testing.T, b backend.Backend, p string) []byte {
		t.Helper()
		v, _, err := b.Get(ctx, p)
		if err != nil {
			t.Fatalf("Get %q: %v", p, err)
		}
		return v
	}

	t.Run("Get/NotFound", func(t *testing.T) {
		b := cfg.Open(t)
		defer b.Close() //nolint:errcheck
		_, _, err := b.Get(ctx, path("missing"))
		if !errors.Is(err, backend.ErrNotFound) {
			t.Fatalf("Get on a missing path: got %v, want ErrNotFound", err)
		}
	})

	if cfg.ReadOnly {
		t.Run("Seeded/Get", func(t *testing.T) {
			b := cfg.Open(t)
			defer b.Close() //nolint:errcheck
			for p, want := range cfg.Seeded {
				if got := get(t, b, p); string(got) != want {
					t.Errorf("Get %q: value does not match the seeded one", p)
				}
			}
		})
		t.Run("Seeded/List", func(t *testing.T) {
			b := cfg.Open(t)
			defer b.Close() //nolint:errcheck
			entries, err := b.List(ctx, "")
			if err != nil {
				t.Fatalf("List: %v", err)
			}
			seen := map[string]bool{}
			for _, e := range entries {
				seen[e.Path] = true
			}
			for p := range cfg.Seeded {
				if !seen[p] {
					t.Errorf("List: missing %q", p)
				}
			}
		})
		t.Run("Writes/Refused", func(t *testing.T) {
			b := cfg.Open(t)
			defer b.Close() //nolint:errcheck
			if err := b.Set(ctx, path("w"), []byte("x"), backend.Meta{}); !errors.Is(err, backend.ErrNotSupported) {
				t.Errorf("Set on a read-only backend: got %v, want ErrNotSupported", err)
			}
			if err := b.Delete(ctx, path("w")); !errors.Is(err, backend.ErrNotSupported) {
				t.Errorf("Delete on a read-only backend: got %v, want ErrNotSupported", err)
			}
		})
		closeTwice(t, cfg)
		return
	}

	t.Run("Set/Get roundtrip", func(t *testing.T) {
		b := cfg.Open(t)
		defer b.Close() //nolint:errcheck
		p := path("roundtrip")
		want := []byte("live-Value with spaces, \"quotes\" and ünïcödé " + randomHex(t, 8))
		set(t, b, p, want)
		if got := get(t, b, p); string(got) != string(want) {
			t.Fatal("Get after Set returned a different value")
		}
	})

	t.Run("Set/overwrite is read live", func(t *testing.T) {
		// A second backend instance reads what the first wrote, and an
		// overwrite is visible at once: no value cache serves stale data.
		w := cfg.Open(t)
		defer w.Close() //nolint:errcheck
		r := cfg.Open(t)
		defer r.Close() //nolint:errcheck
		p := path("overwrite")
		set(t, w, p, []byte("first"))
		if got := get(t, r, p); string(got) != "first" {
			t.Fatal("second instance did not read the first value")
		}
		set(t, w, p, []byte("second"))
		if got := get(t, r, p); string(got) != "second" {
			t.Fatal("overwrite not visible on the next read")
		}
	})

	t.Run("Delete then NotFound then Set again", func(t *testing.T) {
		b := cfg.Open(t)
		defer b.Close() //nolint:errcheck
		p := path("delete")
		set(t, b, p, []byte("to-delete"))
		if err := b.Delete(ctx, p); err != nil {
			t.Fatalf("Delete: %v", err)
		}
		if _, _, err := b.Get(ctx, p); !errors.Is(err, backend.ErrNotFound) {
			t.Fatalf("Get after Delete: got %v, want ErrNotFound", err)
		}
		set(t, b, p, []byte("recreated"))
		if got := get(t, b, p); string(got) != "recreated" {
			t.Fatal("Set after Delete did not take")
		}
	})

	t.Run("List/metadata-only", func(t *testing.T) {
		b := cfg.Open(t)
		defer b.Close() //nolint:errcheck
		pa, pb := path("list", "a"), path("list", "b")
		secretA, secretB := "list-secret-"+randomHex(t, 8), "list-secret-"+randomHex(t, 8)
		set(t, b, pa, []byte(secretA))
		set(t, b, pb, []byte(secretB))
		entries, err := b.List(ctx, "")
		if err != nil {
			t.Fatalf("List: %v", err)
		}
		seen := map[string]bool{}
		for _, e := range entries {
			seen[e.Path] = true
			if strings.Contains(e.Path, secretA) || strings.Contains(e.Path, secretB) {
				t.Fatal("List entry carries a value")
			}
		}
		if !seen[pa] || !seen[pb] {
			t.Errorf("List: missing %q or %q", pa, pb)
		}
	})

	t.Run("Errors/carry no value", func(t *testing.T) {
		b := cfg.Open(t)
		defer b.Close() //nolint:errcheck
		secret := "never-in-an-error-" + randomHex(t, 8)
		p := path("errs")
		set(t, b, p, []byte(secret))
		for _, err := range []error{
			func() error { _, _, err := b.Get(ctx, path("errs-missing")); return err }(),
			b.Delete(ctx, path("errs-missing-2")),
		} {
			if err != nil && strings.Contains(err.Error(), secret) {
				t.Fatal("an error message carries a stored value")
			}
		}
	})

	closeTwice(t, cfg)
}

func closeTwice(t *testing.T, cfg LiveConfig) {
	t.Run("Close/idempotent", func(t *testing.T) {
		b := cfg.Open(t)
		if err := b.Close(); err != nil {
			t.Errorf("Close: %v", err)
		}
		if err := b.Close(); err != nil {
			t.Errorf("second Close: %v", err)
		}
	})
}

func randomHex(t *testing.T, n int) string {
	t.Helper()
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(b)
}
