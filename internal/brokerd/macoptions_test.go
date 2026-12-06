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

func TestApplyMacAdmitsMacUserAccounts(t *testing.T) {
	var o Options
	o.StateRoot = t.TempDir()
	o.applyMac("/usr/local/libexec/keylatch/keylatchd")
	for _, uid := range []uint32{501, 502, 1000, DefaultMaxUID} {
		if !o.Allow(uid) {
			t.Errorf("uid %d is a macOS person's account and must be admitted", uid)
		}
	}
	for _, uid := range []uint32{0, 89, 300, 399, 499, DefaultMaxUID + 1} {
		if o.Allow(uid) {
			t.Errorf("uid %d is not a person's account and must not reach a partition", uid)
		}
	}

	only := func(uid uint32) bool { return uid == 777 }
	o2 := Options{StateRoot: t.TempDir(), Allow: only}
	o2.applyMac("/x/keylatchd")
	if o2.Allow(501) || !o2.Allow(777) {
		t.Fatal("an admission rule the caller chose was replaced")
	}
}

type fakePresenceMethod struct{}

func (*fakePresenceMethod) Name() string { return "fake" }
func (*fakePresenceMethod) Verify(context.Context, Subject, string, string) error {
	return nil
}
