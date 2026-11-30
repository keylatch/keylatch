//go:build unix

package brokerd

import (
	"context"
	"errors"
	"strings"
	"testing"
)

func TestMacUserUID(t *testing.T) {
	for uid, want := range map[uint32]bool{0: false, 70: false, 300: false, 399: false, 499: false, 500: true, 501: true, 1000: true, 60000: true, 60001: false} {
		if got := macUserUID(uid); got != want {
			t.Errorf("macUserUID(%d) = %v, want %v", uid, got, want)
		}
	}
	for uid := uint32(macFirstSvcID); uid <= macLastSvcID; uid++ {
		if macUserUID(uid) {
			t.Fatalf("service account %d reaches a user partition", uid)
		}
	}
}

func TestMacServicesCreateTakesTheLock(t *testing.T) {
	sim := newMacSim(t)
	svc := sim.services()
	var held, taken int
	svc.Lock = func(context.Context) (func(), error) {
		taken++
		held++
		return func() { held-- }, nil
	}
	sim.racer = func(int) {
		if held != 1 {
			t.Error("an account was created without the lock held")
		}
	}
	if err := svc.Create(context.Background(), "worker", []string{"/bin/true"}, false); err != nil {
		t.Fatal(err)
	}
	if taken != 1 || held != 0 {
		t.Fatalf("lock taken %d times, still held %d", taken, held)
	}
	svc.Lock = func(context.Context) (func(), error) { return nil, errors.New("busy") }
	if err := svc.Create(context.Background(), "other", []string{"/bin/true"}, false); err == nil || sim.users["_kl_svc_other"] != 0 {
		t.Fatalf("create without the lock = %v, %v", err, sim.users)
	}
}

func TestMacServicesCreateRollsBackADuplicateID(t *testing.T) {
	sim := newMacSim(t)
	sim.racer = func(id int) { sim.users["_someone"] = id }
	err := sim.services().Create(context.Background(), "worker", []string{"/bin/true"}, false)
	if err == nil || !strings.Contains(err.Error(), "also held") {
		t.Fatalf("create = %v", err)
	}
	if _, ok := sim.users["_kl_svc_worker"]; ok {
		t.Fatal("the account that shared an id remains")
	}
	if _, ok := sim.groups["_kl_svc_worker"]; ok {
		t.Fatal("its group remains")
	}
}

func TestMacServicesNeverAdoptALeftoverGroup(t *testing.T) {
	sim := newMacSim(t)
	sim.groups["_kl_svc_worker"] = 305
	svc := sim.services()
	if !svc.Exists(context.Background(), "worker") {
		t.Fatal("a leftover group is not noticed")
	}
	if err := svc.Create(context.Background(), "worker", []string{"/bin/true"}, false); !errors.Is(err, ErrMacServiceExists) {
		t.Fatalf("create over a leftover group = %v", err)
	}
	if sim.groups["_kl_svc_worker"] != 305 {
		t.Fatal("the leftover group was changed")
	}
	// Replacing never adopts it either when the account itself is gone.
	if err := svc.Create(context.Background(), "worker", []string{"/bin/true"}, true); err == nil || !strings.Contains(err.Error(), "group") {
		t.Fatalf("replace over a leftover group = %v", err)
	}
}

func TestMacServicesRefuseControlCharacters(t *testing.T) {
	sim := newMacSim(t)
	for _, arg := range []string{"a\nb", "a\x00b", "a\x1bb", "a\x7fb", "a\tb"} {
		if err := sim.services().Create(context.Background(), "worker", []string{"/bin/true", arg}, false); err == nil || len(sim.cmds) != 0 {
			t.Errorf("%q accepted (commands %v)", arg, sim.cmds)
		}
	}
}

func TestUninstallRemovesServices(t *testing.T) {
	var found bool
	for _, c := range MacUninstallCommands() {
		found = found || (strings.Contains(c, "_kl_svc_") && strings.Contains(c, "dscl . -delete /Users/") && strings.Contains(c, "rm -f /Library/LaunchDaemons/dev.keylatch.svc."))
	}
	if !found {
		t.Fatal("the uninstall commands leave the service accounts and property lists")
	}
}
