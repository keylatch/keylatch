//go:build !experimental

package backend

import (
	"errors"
	"strings"
	"testing"
)

// A release build refuses each backend only an experimental build contains
// with a sentence that names it and says it is not in this release, never with
// "unknown backend", and an opt-in in the environment does not open it.
func TestCheckSupported_BackendsNotInThisReleaseAreRefusedByName(t *testing.T) {
	t.Setenv(AllowUnsupportedEnv, "gcp-sm,azure-kv,doppler,infisical,op-connect,bws")
	names := map[string]string{
		"gcp-sm": "gcp-sm", "gcpsm": "gcp-sm",
		"azure-kv": "azure-kv", "azurekv": "azure-kv", "azure-keyvault": "azure-kv",
		"doppler": "doppler", "infisical": "infisical",
		"op-connect": "op-connect", "opconnect": "op-connect",
		"bws": "bws",
	}
	for input, want := range names {
		canonical, ok := CanonicalName(input)
		if !ok || canonical != want {
			t.Fatalf("CanonicalName(%q) = %q, %v; the name must resolve so the gate can explain it", input, canonical, ok)
		}
		err := CheckSupported(canonical)
		var ne *NotInReleaseError
		if !errors.As(err, &ne) {
			t.Fatalf("CheckSupported(%q) = %v, want NotInReleaseError", canonical, err)
		}
		if !errors.Is(err, ErrUnsupportedBackend) || !errors.Is(err, ErrUnavailable) {
			t.Errorf("%q: must match the unsupported and unavailable sentinels", canonical)
		}
		msg := err.Error()
		if !strings.Contains(msg, `"`+canonical+`"`) || !strings.Contains(msg, "not in this release") || !strings.Contains(msg, "bw, op") {
			t.Errorf("%q: message must name the backend, say it is not in this release and name the supported managers: %s", canonical, msg)
		}
		if strings.Contains(msg, "unknown backend") || strings.Contains(msg, AllowUnsupportedEnv) {
			t.Errorf("%q: unexpected wording: %s", canonical, msg)
		}
	}
	for _, name := range KnownCanonicalNames() {
		if _, hidden := notInRelease[name]; hidden {
			t.Errorf("KnownCanonicalNames lists %q, which is not in this release", name)
		}
	}
}
