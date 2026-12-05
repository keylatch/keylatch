package audit

import (
	"context"
	"errors"
	"strings"
	"testing"
	"testing/iotest"
	"time"
)

func logTagged(t *testing.T, l *Logger, n int, tag string) {
	t.Helper()
	for i := 0; i < n; i++ {
		if err := l.Log(context.Background(), Event{Action: ActionSet, Outcome: OutcomeOK, Extra: map[string]any{"reason": tag}}); err != nil {
			t.Fatal(err)
		}
	}
}

func withReadHook(t *testing.T, f func(int)) {
	t.Helper()
	afterReadSnapshot = f
	t.Cleanup(func() { afterReadSnapshot = nil })
}

// A write does not wait behind a scan that has begun and is not finished.
func TestScanDoesNotHoldTheWriteLock(t *testing.T) {
	l, _, _ := openSmallLog(t, 1<<30, 3)
	logTagged(t, l, 5, "before")
	started, release := make(chan struct{}), make(chan struct{})
	withReadHook(t, func(int) { close(started); <-release })

	type result struct {
		events []Event
		err    error
	}
	done := make(chan result, 1)
	go func() { e, err := l.Scan(SinceOpts{}); done <- result{e, err} }()
	<-started

	written := make(chan error, 1)
	go func() {
		written <- l.Log(context.Background(), Event{Action: ActionSet, Outcome: OutcomeOK, Extra: map[string]any{"reason": "during"}})
	}()
	select {
	case err := <-written:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("a write waited behind a scan")
	}
	close(release)
	got := <-done
	afterReadSnapshot = nil
	if got.err != nil || len(got.events) != 5 {
		t.Fatalf("scan = %d events, %v; want the 5 that were there when it began", len(got.events), got.err)
	}
	if all, err := l.Scan(SinceOpts{}); err != nil || len(all) != 6 {
		t.Fatalf("a later scan = %d, %v", len(all), err)
	}
}

func TestVerifyReadsASnapshotWithoutTheLock(t *testing.T) {
	l, _, salt := openSmallLog(t, 1<<30, 3)
	logTagged(t, l, 3, "x")
	withReadHook(t, func(int) { logTagged(t, l, 2, "during") })
	r, err := l.Verify(salt)
	if err != nil || r.TotalLines != 3 || r.Verified != 3 || r.FirstBadLine != 0 {
		t.Fatalf("verify = %+v, %v", r, err)
	}
	afterReadSnapshot = nil
	if r, err = l.Verify(salt); err != nil || r.TotalLines != 5 || r.FirstBadLine != 0 {
		t.Fatalf("verify after = %+v, %v", r, err)
	}
}

func TestScanRetriesOnceWhenTheLogIsRotatedUnderIt(t *testing.T) {
	l, _, _ := openSmallLog(t, 1<<30, 3)
	logTagged(t, l, 4, "old")
	var attempts []int
	withReadHook(t, func(a int) {
		attempts = append(attempts, a)
		if a == 0 {
			if err := l.Rotate(); err != nil {
				t.Error(err)
			}
		}
	})
	events, err := l.Scan(SinceOpts{})
	if err != nil {
		t.Fatal(err)
	}
	if len(attempts) != 2 {
		t.Fatalf("attempts = %v, want one retry", attempts)
	}
	for _, e := range events {
		if e.Extra["reason"] == "old" {
			t.Fatal("the retry read the rotated file")
		}
	}
}

func TestScanGivesUpWhenTheLogKeepsMoving(t *testing.T) {
	l, _, _ := openSmallLog(t, 1<<30, 5)
	logTagged(t, l, 2, "x")
	calls := 0
	withReadHook(t, func(int) { calls++; _ = l.Rotate() })
	if _, err := l.Scan(SinceOpts{}); !errors.Is(err, errLogMoved) {
		t.Fatalf("Scan = %v, want errLogMoved", err)
	}
	if calls != 2 {
		t.Fatalf("tried %d times, want 2", calls)
	}
}

func TestLineScannerReportsAReadError(t *testing.T) {
	boom := errors.New("boom")
	s := newLineScanner(iotest.ErrReader(boom))
	for s.Scan() {
	}
	if !errors.Is(s.Err(), boom) {
		t.Fatalf("Err = %v", s.Err())
	}
	s = newLineScanner(strings.NewReader("a\nb"))
	for s.Scan() {
	}
	if s.Err() != nil {
		t.Fatalf("a clean end reported %v", s.Err())
	}
}
