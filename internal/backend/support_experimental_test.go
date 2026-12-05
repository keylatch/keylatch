//go:build experimental

package backend

import (
	"bytes"
	"errors"
	"strings"
	"testing"
)

func TestCheckSupported_RefusesWithoutOptIn(t *testing.T) {
	t.Setenv(AllowUnsupportedEnv, "")
	for _, id := range []string{"doppler", "op-connect"} {
		err := CheckSupported(id)
		if !errors.Is(err, ErrUnsupportedBackend) {
			t.Fatalf("CheckSupported(%q) = %v, want ErrUnsupportedBackend", id, err)
		}
		msg := err.Error()
		if !strings.Contains(msg, `"`+id+`"`) || !strings.Contains(msg, "not supported") || !strings.Contains(msg, "bw, op") {
			t.Errorf("message for %q does not name the backend and the supported managers: %s", id, msg)
		}
	}
}

func TestCheckSupported_OptInIsPerBackendAndWarnsOnce(t *testing.T) {
	var out bytes.Buffer
	oldOut := warnOut
	warnOut = &out
	warnedMu.Lock()
	warned = map[string]bool{}
	warnedMu.Unlock()
	t.Cleanup(func() { warnOut = oldOut })

	t.Setenv(AllowUnsupportedEnv, " azurekv , gcpsm")
	for _, id := range []string{"gcp-sm", "gcp-sm", "azure-kv"} {
		if err := CheckSupported(id); err != nil {
			t.Fatalf("CheckSupported(%q) with opt-in = %v", id, err)
		}
	}
	if err := CheckSupported("doppler"); !errors.Is(err, ErrUnsupportedBackend) {
		t.Errorf("opt-in for azure-kv and gcp-sm must not open doppler: %v", err)
	}
	if got := strings.Count(out.String(), `using backend "gcp-sm"`); got != 1 {
		t.Errorf("gcp-sm notice printed %d times, want once:\n%s", got, out.String())
	}
	if !strings.Contains(out.String(), `using backend "azure-kv"`) || !strings.Contains(out.String(), "Unproven:") {
		t.Errorf("gcp-sm notice missing or does not say what is unproven:\n%s", out.String())
	}
}

func TestUnsupportedError_OptInBackendsNameTheirDoc(t *testing.T) {
	t.Setenv(AllowUnsupportedEnv, "")
	for _, name := range []string{"doppler", "op-connect"} {
		err := CheckSupported(name)
		var ue *UnsupportedError
		if !errors.As(err, &ue) {
			t.Fatalf("%s: want UnsupportedError, got %v", name, err)
		}
		msg := err.Error()
		if !ue.OptIn || !strings.HasSuffix(msg, "docs/backends/moving-off-file.md#backends-that-are-not-in-this-release") || !strings.Contains(msg, AllowUnsupportedEnv+"="+name) {
			t.Errorf("%s: unexpected message %q", name, msg)
		}
	}
}

func TestOptInEnvValue_KeepsOnlyBackendsTheManifestOpensToOptIn(t *testing.T) {
	t.Setenv(AllowUnsupportedEnv, " file, keychain,gcpsm,gcpsm,bw,awssm,bogus")
	if got := OptInEnvValue(); got != "gcp-sm" {
		t.Errorf("OptInEnvValue = %q, want gcp-sm", got)
	}
	t.Setenv(AllowUnsupportedEnv, "")
	if got := OptInEnvValue(); got != "" {
		t.Errorf("OptInEnvValue = %q, want empty", got)
	}
}
