//go:build unix

package brokerd

import (
	"context"
	"strings"
	"testing"
	"time"
)

func TestLockHelperHoldsUntilReleased(t *testing.T) {
	unlock, err := startLockHelper(context.Background(), "/bin/sh", "-c", "echo "+lockedLine+"; cat >/dev/null")
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() { unlock(); close(done) }()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("releasing the lock did not end the helper")
	}
}

// A lock another enrollment holds is a bounded wait that ends in a clear
// message: lockf gives up with status 75 after its timeout and prints nothing.
func TestLockHelperHeldElsewhereFailsClearly(t *testing.T) {
	start := time.Now()
	_, err := startLockHelper(context.Background(), "/bin/sh", "-c", "exit 75")
	if err == nil || !strings.Contains(err.Error(), "another service enrollment holds the account lock") {
		t.Fatalf("held lock = %v", err)
	}
	if time.Since(start) > 10*time.Second {
		t.Fatal("the failure was not prompt")
	}
}

func TestLockHelperWaitEndsWithTheContext(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err := startLockHelper(ctx, "/bin/sh", "-c", "sleep 30")
	if err == nil || time.Since(start) > 10*time.Second {
		t.Fatalf("a helper that never takes the lock = %v after %s", err, time.Since(start))
	}
}

func TestLockHelperThatCannotStart(t *testing.T) {
	if _, err := startLockHelper(context.Background(), "/nonexistent/lockf"); err == nil {
		t.Fatal("a missing helper took the lock")
	}
}
