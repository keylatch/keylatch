package brokerd

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"
)

func lockoutRig() (*Presence, *time.Time) {
	now := time.Unix(1_800_000_000, 0)
	return &Presence{Proofs: NewProofs(func() time.Time { return now })}, &now
}

func TestUnansweredAndUnavailableDoNotCountAsDeclines(t *testing.T) {
	p, _ := lockoutRig()
	for _, err := range []error{
		ErrPromptTimeout,
		fmt.Errorf("wrapped: %w", ErrPresenceTimeout),
		context.DeadlineExceeded,
		fmt.Errorf("%w: no session", ErrPresenceUnavailable),
	} {
		for i := 0; i < 3*LockoutAfter; i++ {
			if p.outcome("1000|", err) {
				t.Fatalf("%v locked the user out", err)
			}
		}
	}
	if len(p.fails) != 0 {
		t.Fatalf("unanswered prompts left %d entries behind", len(p.fails))
	}
	if p.locked("1000|") {
		t.Fatal("the user is locked out")
	}
}

func TestDeclinesAddUpOnlyWithinTheDecayWindow(t *testing.T) {
	p, now := lockoutRig()
	decline := errors.New("declined")

	// Spread out, they never add up.
	for i := 0; i < 5*LockoutAfter; i++ {
		if p.outcome("1000|", decline) {
			t.Fatalf("decline %d locked the user out", i)
		}
		*now = now.Add(declineDecay + time.Second)
	}

	// In a row, they do.
	var locked bool
	for i := 0; i < LockoutAfter; i++ {
		locked = p.outcome("1000|", decline)
		*now = now.Add(time.Second)
	}
	if !locked || !p.locked("1000|") {
		t.Fatal("declines in a row did not lock the user out")
	}
	if len(p.fails) != 1 {
		t.Fatalf("%d entries for one user", len(p.fails))
	}

	// An approval clears the count and the entry.
	*now = now.Add(LockoutFor + time.Second)
	p.outcome("1000|", nil)
	if len(p.fails) != 0 {
		t.Fatalf("an approval left %d entries", len(p.fails))
	}
}

func TestOldEntriesOfOtherRequestersAreDropped(t *testing.T) {
	p, now := lockoutRig()
	p.outcome("1001|", errors.New("declined"))
	*now = now.Add(declineDecay + time.Minute)
	p.outcome("1000|", errors.New("declined"))
	if _, ok := p.fails["1001|"]; ok {
		t.Fatal("a decline from long ago is still remembered")
	}
}
