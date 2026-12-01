package backend

import (
	"bytes"
	"errors"
	"slices"
	"strings"
	"testing"
)

func TestCheckSupported_EnabledManagersNeedNoOptIn(t *testing.T) {
	t.Setenv(AllowUnsupportedEnv, "")
	for _, id := range []string{"op", "bw"} {
		if err := CheckSupported(id); err != nil {
			t.Errorf("CheckSupported(%q) = %v, want nil", id, err)
		}
	}
}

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

func TestCheckSupported_PreviewBackendsOpenWithoutOptInOrNotice(t *testing.T) {
	var out bytes.Buffer
	oldOut := warnOut
	warnOut = &out
	t.Cleanup(func() { warnOut = oldOut })

	for _, env := range []string{"", "file", "keychain"} {
		t.Setenv(AllowUnsupportedEnv, env)
		for _, id := range []string{"file", "keychain"} {
			if err := CheckSupported(id); err != nil {
				t.Errorf("CheckSupported(%q) with %s=%q = %v, want nil", id, AllowUnsupportedEnv, env, err)
			}
		}
	}
	if out.Len() != 0 {
		t.Errorf("opening a preview backend printed a notice: %s", out.String())
	}
	if OptedIn("file") || OptInAllowed("file") {
		t.Error("file is enabled, so it needs no opt-in")
	}
}

func TestManagerLists(t *testing.T) {
	supported, selectable := SupportedManagers(), SelectableManagers()
	if got := strings.Join(supported, ","); got != "bw,op,vault,aws-sm,sops" {
		t.Errorf("SupportedManagers = %s", got)
	}
	if len(selectable) != len(supported)+2 || selectable[len(selectable)-1] != "file" || selectable[len(selectable)-2] != "keychain" {
		t.Errorf("SelectableManagers = %v, want the supported managers then keychain and file", selectable)
	}
	for _, id := range supported {
		if !slices.Contains(selectable, id) {
			t.Errorf("selectable list misses supported manager %q", id)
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

func TestUnsupportedError_NamesTheBackendAndItsDoc(t *testing.T) {
	t.Setenv(AllowUnsupportedEnv, "")
	cases := []struct {
		name, doc, optIn string
		wantOptIn        bool
	}{
		{"doppler", "docs/backends/moving-off-file.md#other-opt-in-backends", AllowUnsupportedEnv + "=doppler", true},
		{"op-connect", "docs/backends/moving-off-file.md#other-opt-in-backends", AllowUnsupportedEnv + "=op-connect", true},
		{"made-up", "docs/backends/moving-off-file.md#backends-that-cannot-be-enabled", "", false},
	}
	for _, c := range cases {
		err := CheckSupported(c.name)
		var ue *UnsupportedError
		if !errors.As(err, &ue) {
			t.Fatalf("%s: want UnsupportedError, got %v", c.name, err)
		}
		msg := err.Error()
		if ue.OptIn != c.wantOptIn || !strings.Contains(msg, `"`+c.name+`"`) || !strings.HasSuffix(msg, c.doc) {
			t.Errorf("%s: unexpected message %q", c.name, msg)
		}
		if strings.Contains(msg, AllowUnsupportedEnv+"=") != c.wantOptIn {
			t.Errorf("%s: opt-in hint mismatch in %q", c.name, msg)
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

func TestCheckSupported_RemovedBackendsNameTheBackendAndSuggestSupportedOnes(t *testing.T) {
	t.Setenv(AllowUnsupportedEnv, "keeper,lastpass,proton-pass")
	for _, name := range []string{"keeper", "lastpass", "proton-pass", "protonpass"} {
		canonical, ok := CanonicalName(name)
		if !ok {
			t.Fatalf("CanonicalName(%q) must resolve so the gate can explain the removal", name)
		}
		err := CheckSupported(canonical)
		var re *RemovedError
		if !errors.As(err, &re) {
			t.Fatalf("CheckSupported(%q) = %v, want RemovedError", canonical, err)
		}
		if !errors.Is(err, ErrUnsupportedBackend) || !errors.Is(err, ErrUnavailable) {
			t.Errorf("%q: removed backend must match the unsupported and unavailable sentinels", canonical)
		}
		msg := err.Error()
		if !strings.Contains(msg, `"`+canonical+`"`) || !strings.Contains(msg, "was removed") || !strings.Contains(msg, "bw, op") {
			t.Errorf("%q: message must name the backend and the supported managers: %s", canonical, msg)
		}
		if strings.Contains(msg, AllowUnsupportedEnv) {
			t.Errorf("%q: message must not suggest the opt-in: %s", canonical, msg)
		}
	}
	for _, name := range KnownCanonicalNames() {
		if _, removed := removedBackends[name]; removed {
			t.Errorf("KnownCanonicalNames lists removed backend %q", name)
		}
	}
}
