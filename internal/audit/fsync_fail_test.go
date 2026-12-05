// fsync_fail_test.go
// Verifies that a failed background fsync puts the logger into a sticky error
// state: every later Log and Ready fails with ErrUnavailable, which is what
// makes the gateway refuse audited operations with 503.
package audit

import (
	"context"
	"errors"
	"testing"
	"time"
)

var errFakeSync = errors.New("injected fsync failure")

func TestBackgroundFsyncFailureIsSticky(t *testing.T) {
	l, _, _ := openSmallLog(t, 1<<20, 3)
	l.syncEvery = time.Millisecond
	l.fsyncFailHook = func() error { return errFakeSync }
	ctx := context.Background()

	// The write itself succeeds: the fsync happens after Log returns.
	if err := l.Log(ctx, Event{Action: ActionRead, Outcome: OutcomeOK}); err != nil {
		t.Fatalf("first Log: %v", err)
	}

	deadline := time.Now().Add(5 * time.Second)
	var err error
	for time.Now().Before(deadline) {
		if err = l.Log(ctx, Event{Action: ActionWrite, Outcome: OutcomeOK}); err != nil {
			break
		}
		time.Sleep(time.Millisecond)
	}
	if !errors.Is(err, ErrAuditFsyncFailed) || !errors.Is(err, ErrUnavailable) {
		t.Fatalf("Log after a failed fsync = %v, want ErrAuditFsyncFailed and ErrUnavailable", err)
	}

	// Sticky: a working disk does not clear it.
	l.mu.Lock()
	l.fsyncFailHook = nil
	l.mu.Unlock()
	for range 3 {
		if err := l.Log(ctx, Event{Action: ActionRead, Outcome: OutcomeOK}); !errors.Is(err, ErrUnavailable) {
			t.Fatalf("Log in the failed state = %v, want ErrUnavailable", err)
		}
	}
	// Ready is what the gateway checks to answer 503 before acting.
	if err := Ready(AsEmitter(l)); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("Ready in the failed state = %v, want ErrUnavailable", err)
	}
	if err := l.Rotate(); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("Rotate in the failed state = %v, want ErrUnavailable", err)
	}
	if err := l.Close(); !errors.Is(err, ErrAuditFsyncFailed) {
		t.Fatalf("Close in the failed state = %v, want the fsync failure", err)
	}
}

func TestFsyncFailureAtCloseIsReported(t *testing.T) {
	l, _, _ := openSmallLog(t, 1<<20, 3)
	l.syncEvery = time.Hour
	l.fsyncFailHook = func() error { return errFakeSync }
	if err := l.Log(context.Background(), Event{Action: ActionRead, Outcome: OutcomeOK}); err != nil {
		t.Fatal(err)
	}
	if err := l.Close(); !errors.Is(err, ErrAuditFsyncFailed) {
		t.Fatalf("Close = %v, want ErrAuditFsyncFailed", err)
	}
}
