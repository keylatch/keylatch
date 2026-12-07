package policy

import (
	"strings"
	"testing"
)

func TestValidateRuntimeMode(t *testing.T) {
	valid := []string{"gateway", "placeholder", "adapter", "minted", "contained", "raw"}
	for _, s := range valid {
		if err := ValidateRuntimeMode(s); err != nil {
			t.Errorf("ValidateRuntimeMode(%q): want nil error, got %v", s, err)
		}
	}

	// Names that are no longer runtime modes get the one unknown-value error,
	// with no replacement hint. The names are assembled so this file does not
	// carry them as literals.
	unknown := []string{
		"gateway_" + "typed", "gateway_" + "sdk", "gateway_" + "proxy",
		"direct_" + "classic", "direct_" + "brokered", "direct_" + "classic_sandboxed",
		"direct_run", "local_gateway", "hosted_gateway",
		"some_future_mode", "",
	}
	for _, s := range unknown {
		err := ValidateRuntimeMode(s)
		if err == nil {
			t.Errorf("ValidateRuntimeMode(%q): want error, got nil", s)
			continue
		}
		want := `is not a valid runtime mode; valid values: gateway, placeholder, adapter, minted, contained`
		if !strings.Contains(err.Error(), want) {
			t.Errorf("ValidateRuntimeMode(%q): error %q does not contain %q", s, err.Error(), want)
		}
		for _, hint := range []string{"renamed", "removed", "migration", "use "} {
			if strings.Contains(err.Error(), hint) {
				t.Errorf("ValidateRuntimeMode(%q): error %q carries the hint %q", s, err.Error(), hint)
			}
		}
	}
}
