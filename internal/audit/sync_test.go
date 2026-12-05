package audit

import (
	"context"
	"errors"
	"os"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// countSyncs replaces fsync with a counter.
func countSyncs(l *Logger) *atomic.Int64 {
	var n atomic.Int64
	l.mu.Lock()
	l.fsyncFailHook = func() error { n.Add(1); return nil }
	l.mu.Unlock()
	return &n
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(time.Millisecond) {
		if cond() {
			return
		}
	}
	t.Fatalf("timed out waiting for %s", what)
}

func TestEventsAreSyncedAfterTheInterval(t *testing.T) {
	l, _, _ := openSmallLog(t, 1<<20, 3)
	n := countSyncs(l)
	start := time.Now()
	if err := l.Log(context.Background(), Event{Action: ActionRead, Outcome: OutcomeOK}); err != nil {
		t.Fatal(err)
	}
	if n.Load() != 0 {
		t.Fatal("Log fsynced before returning")
	}
	waitFor(t, "the interval fsync", func() bool { return n.Load() == 1 })
	if d := time.Since(start); d < syncInterval {
		t.Fatalf("fsync after %v, before the %v interval", d, syncInterval)
	}
	time.Sleep(2 * syncInterval)
	if n.Load() != 1 {
		t.Fatalf("idle log fsynced %d times, want 1", n.Load())
	}
}

func TestFullBatchSyncsBeforeTheInterval(t *testing.T) {
	l, _, _ := openSmallLog(t, 1<<20, 3)
	l.syncEvery = time.Hour
	n := countSyncs(l)
	for range syncBatch - 1 {
		if err := l.Log(context.Background(), Event{Action: ActionRead, Outcome: OutcomeOK}); err != nil {
			t.Fatal(err)
		}
	}
	time.Sleep(20 * time.Millisecond)
	if n.Load() != 0 {
		t.Fatalf("fsynced %d times before a full batch", n.Load())
	}
	if err := l.Log(context.Background(), Event{Action: ActionRead, Outcome: OutcomeOK}); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "the batch fsync", func() bool { return n.Load() == 1 })
}

func TestCloseSyncsAndIsIdempotent(t *testing.T) {
	before := runtime.NumGoroutine()
	l, _, _ := openSmallLog(t, 1<<20, 3)
	l.syncEvery = time.Hour
	n := countSyncs(l)
	if err := l.Log(context.Background(), Event{Action: ActionRead, Outcome: OutcomeOK}); err != nil {
		t.Fatal(err)
	}
	if err := l.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if n.Load() != 1 {
		t.Fatalf("Close fsynced %d times, want 1", n.Load())
	}
	if err := l.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}
	select {
	case <-l.syncDone:
	default:
		t.Fatal("syncer still running after Close")
	}
	waitFor(t, "goroutines to settle", func() bool { return runtime.NumGoroutine() <= before })
	if err := l.Log(context.Background(), Event{Action: ActionRead, Outcome: OutcomeOK}); !errors.Is(err, ErrLogClosed) {
		t.Fatalf("Log after Close = %v, want ErrLogClosed", err)
	}
}

func TestRotationSyncsBeforeRename(t *testing.T) {
	l, path, _ := openSmallLog(t, 1<<20, 3)
	l.syncEvery = time.Hour
	var syncs, renamedEarly atomic.Int64
	l.mu.Lock()
	l.fsyncFailHook = func() error {
		syncs.Add(1)
		if _, err := os.Stat(rotatedName(path, 1)); err == nil {
			renamedEarly.Add(1)
		}
		return nil
	}
	l.mu.Unlock()
	if err := l.Log(context.Background(), Event{Action: ActionRead, Outcome: OutcomeOK}); err != nil {
		t.Fatal(err)
	}
	if err := l.Rotate(); err != nil {
		t.Fatal(err)
	}
	if syncs.Load() == 0 {
		t.Fatal("rotation did not fsync")
	}
	if renamedEarly.Load() != 0 {
		t.Fatal("the file was renamed before it was fsynced")
	}
}

func TestRotationStopsOnFsyncFailure(t *testing.T) {
	l, path, _ := openSmallLog(t, 1<<20, 3)
	l.syncEvery = time.Hour
	l.mu.Lock()
	l.fsyncFailHook = func() error { return errFakeSync }
	l.mu.Unlock()
	if err := l.Rotate(); !errors.Is(err, ErrAuditFsyncFailed) {
		t.Fatalf("Rotate = %v, want ErrAuditFsyncFailed", err)
	}
	if _, err := os.Stat(rotatedName(path, 1)); !os.IsNotExist(err) {
		t.Fatalf("unsynced file was rotated: %v", err)
	}
}

func TestConcurrentAppendsKeepTheChain(t *testing.T) {
	l, path, salt := openSmallLog(t, 4096, 50)
	l.syncEvery = time.Millisecond
	ctx := context.Background()
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			for range 100 {
				if err := l.Log(ctx, Event{Action: ActionRead, Outcome: OutcomeOK}); err != nil {
					t.Errorf("Log: %v", err)
					return
				}
			}
		})
	}
	wg.Wait()
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	if report, err := VerifyChain(path, salt, nil); err != nil || report.FirstBadLine != 0 {
		t.Fatalf("chain: err=%v report=%+v", err, report)
	}
}
