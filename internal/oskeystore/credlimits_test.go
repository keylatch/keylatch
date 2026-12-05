package oskeystore

import (
	"errors"
	"strings"
	"testing"
)

func TestCheckCredentialLimits(t *testing.T) {
	if err := checkCredentialLimits("svc", strings.Repeat("a", maxCredentialUserName)); err != nil {
		t.Fatalf("account at the limit: %v", err)
	}
	if err := checkCredentialLimits("svc", strings.Repeat("a", maxCredentialUserName+1)); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("long account: %v", err)
	}
	// A character outside the BMP is two UTF-16 units.
	if err := checkCredentialLimits("svc", strings.Repeat("\U0001F511", maxCredentialUserName/2+1)); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("surrogate pairs: %v", err)
	}
	if err := checkCredentialLimits(strings.Repeat("s", maxCredentialTarget), "a"); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("long target: %v", err)
	}
	if err := checkCredentialLimits(strings.Repeat("s", maxCredentialTarget-2), "a"); err != nil {
		t.Fatalf("target at the limit: %v", err)
	}
}
