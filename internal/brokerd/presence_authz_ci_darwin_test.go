//go:build darwin && keylatch_ci_presence

package brokerd

import (
	"strings"
	"testing"
)

func TestTestPresenceBuildAcceptsAGrantThatNamesNoOneAndSaysSo(t *testing.T) {
	if !grantAccepted(false, 0, 501) || !grantAccepted(true, 501, 501) || grantAccepted(true, 502, 501) {
		t.Fatal("the test presence build's grant rule is wrong")
	}
	if (&AuthzHelper{}).preAuthorized([]byte{1}) {
		t.Fatal("the test presence build refused a pre-authorized grant")
	}
	if name := (&AuthzPresence{}).Name(); !strings.Contains(name, "test presence build") {
		t.Fatalf("the method name %q does not show the test presence build", name)
	}
}
