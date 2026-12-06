package onboarding

import "testing"

func TestUICopyHasNoEmptyText(t *testing.T) {
	for key, text := range UI() {
		if text == "" {
			t.Errorf("ui text %q is empty", key)
		}
	}
}
