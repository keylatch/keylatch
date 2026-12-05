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

func TestCheckSupported_EnabledBackendsOpenWithoutOptInOrNotice(t *testing.T) {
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
		t.Errorf("opening an enabled backend printed a notice: %s", out.String())
	}
	if OptedIn("file") || OptInAllowed("file") {
		t.Error("file is enabled, so it needs no opt-in")
	}
}

func TestManagerLists(t *testing.T) {
	supported, selectable := SupportedManagers(), SelectableManagers()
	if got := strings.Join(supported, ","); got != "bw,op,vault,aws-sm,sops,keychain" {
		t.Errorf("SupportedManagers = %s", got)
	}
	if len(selectable) != len(supported)+1 || selectable[len(selectable)-1] != "file" {
		t.Errorf("SelectableManagers = %v, want the supported managers then file", selectable)
	}
	for _, id := range supported {
		if !slices.Contains(selectable, id) {
			t.Errorf("selectable list misses supported manager %q", id)
		}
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

func TestUnsupportedError_NamesTheBackendAndItsDoc(t *testing.T) {
	t.Setenv(AllowUnsupportedEnv, "")
	err := CheckSupported("made-up")
	var ue *UnsupportedError
	if !errors.As(err, &ue) {
		t.Fatalf("want UnsupportedError, got %v", err)
	}
	msg := err.Error()
	if ue.OptIn || !strings.Contains(msg, `"made-up"`) || !strings.HasSuffix(msg, "docs/backends/moving-off-file.md#backends-that-cannot-be-enabled") {
		t.Errorf("unexpected message %q", msg)
	}
	if strings.Contains(msg, AllowUnsupportedEnv+"=") {
		t.Errorf("a backend that cannot be enabled must not suggest the opt-in: %q", msg)
	}
}
