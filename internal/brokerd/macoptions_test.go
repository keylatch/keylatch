//go:build darwin

package brokerd

import (
	"context"
	"testing"
)

func TestApplyMacFillsInWhatIsUnset(t *testing.T) {
	var o Options
	o.StateRoot = t.TempDir()
	o.applyMac("/usr/local/libexec/keylatch/keylatchd")
	if o.Root == nil {
		t.Fatalf("options = %+v", o)
	}
	if p, ok := o.Presence.(*AuthzPresence); !ok || p.Name() != "authorization-services" {
		t.Fatalf("presence = %#v", o.Presence)
	}

	keep := &fakePresenceMethod{}
	o2 := Options{StateRoot: t.TempDir(), Presence: keep}
	o2.applyMac("/x/keylatchd")
	if o2.Presence != PresenceMethod(keep) {
		t.Fatal("a presence method the caller chose was replaced")
	}
}

type fakePresenceMethod struct{}

func (*fakePresenceMethod) Name() string { return "fake" }
func (*fakePresenceMethod) Verify(context.Context, Subject, string, string) error {
	return nil
}
