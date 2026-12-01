package brokerd

import "testing"

// One logon session cannot take every slot for connections waiting to be
// identified, and a slot given back can be taken again.
func TestWaitingConnectionsArePerSessionAndBounded(t *testing.T) {
	w := newWaiting()
	for range primePerSession {
		if !w.take(1) {
			t.Fatal("a session was refused below its share")
		}
	}
	if w.take(1) {
		t.Fatal("a session took more than its share")
	}
	if !w.take(2) {
		t.Fatal("another session was refused while one was full")
	}
	w.give(1)
	if !w.take(1) {
		t.Fatal("a given-back slot could not be taken again")
	}
	all := newWaiting()
	for i := range primeSlots {
		if !all.take(uint32(i)) { //nolint:gosec // G115: a small test count
			t.Fatalf("slot %d refused", i)
		}
	}
	if all.take(primeSlots + 1) {
		t.Fatal("more than primeSlots connections waited at once")
	}
}
