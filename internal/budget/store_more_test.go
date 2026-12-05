package budget

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func logLines(t *testing.T, dir string) int {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(dir, logName))
	if err != nil {
		t.Fatal(err)
	}
	return strings.Count(string(data), "\n")
}

func liveKeys(c *Counter) int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.requests)
}

// TestChurnOfOneShotKeysIsReclaimed records one request for each of many
// actors, lets them all expire, and requires both memory and the log to
// shrink once the counter has been used again.
func TestChurnOfOneShotKeysIsReclaimed(t *testing.T) {
	dir := t.TempDir()
	clock := newClock()
	c := openAt(t, dir, clock, nil)
	defer c.Close() //nolint:errcheck
	ctx := context.Background()
	const actors = minCompactLines + 500
	for i := 0; i < actors; i++ {
		l := Limit{Key: Key{Actor: fmt.Sprintf("actor-%d", i), Connection: "c", Rule: "r"}, Max: 1, Window: time.Hour}
		if err := c.CheckAndRecord(ctx, l); err != nil {
			t.Fatal(err)
		}
	}
	if got := liveKeys(c); got != actors {
		t.Fatalf("keys = %d, want %d", got, actors)
	}
	clock.Advance(25 * time.Hour)
	if err := c.CheckAndRecord(ctx, lim(1, time.Hour)); err != nil {
		t.Fatal(err)
	}
	if got := liveKeys(c); got != 1 {
		t.Fatalf("expired keys must be dropped: %d left", got)
	}
	if got := logLines(t, dir); got != 1 {
		t.Fatalf("log holds %d lines, want 1", got)
	}
}

// TestFailedCompactionBacksOffAndLeaksNothing injects a failure into the
// rewrite: the requests still count, the log is still whole, the rewrite is
// not retried on every request, and no file handle is left behind.
func TestFailedCompactionBacksOffAndLeaksNothing(t *testing.T) {
	dir := t.TempDir()
	clock := newClock()
	var warned atomic.Int64
	c := openAt(t, dir, clock, func(string, ...any) { warned.Add(1) })
	defer c.Close() //nolint:errcheck
	var calls atomic.Int64
	c.createTemp = func(string, string) (*os.File, error) {
		calls.Add(1)
		return nil, errors.New("injected failure")
	}
	ctx := context.Background()
	first := c.file
	for i := 0; i < minCompactLines+50; i++ {
		l := Limit{Key: Key{Actor: fmt.Sprintf("a%d", i), Connection: "c", Rule: "r"}, Max: 1, Window: time.Hour}
		if err := c.CheckAndRecord(ctx, l); err != nil {
			t.Fatalf("request %d: a failed rewrite must not refuse requests: %v", i, err)
		}
	}
	if calls.Load() != 1 || warned.Load() != 1 {
		t.Fatalf("rewrite attempts = %d, warnings = %d; want one each until the backoff passes", calls.Load(), warned.Load())
	}
	if c.file != first {
		t.Fatal("the log handle was replaced by a failed rewrite")
	}
	clock.Advance(compactRetry + time.Second)
	if err := c.CheckAndRecord(ctx, lim(1, time.Hour)); err != nil {
		t.Fatal(err)
	}
	if calls.Load() != 2 {
		t.Fatalf("rewrite must be retried after the backoff, attempts = %d", calls.Load())
	}
	// The successful path closes the handle it replaces.
	c.createTemp = os.CreateTemp
	clock.Advance(compactRetry + time.Second)
	if err := c.CheckAndRecord(ctx, lim(5, time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err := first.Close(); err == nil {
		t.Fatal("the replaced log handle was left open")
	}
}

func TestStaleTemporaryFilesAreRemovedOnOpen(t *testing.T) {
	dir := t.TempDir()
	stale := filepath.Join(dir, logName+".tmp-123")
	if err := os.WriteFile(stale, []byte("junk"), 0o600); err != nil {
		t.Fatal(err)
	}
	c := openAt(t, dir, newClock(), nil)
	defer c.Close() //nolint:errcheck
	if _, err := os.Stat(stale); !os.IsNotExist(err) {
		t.Fatalf("stale temporary file remains: %v", err)
	}
}

func TestWindowLongerThanRetentionIsAnError(t *testing.T) {
	c := openAt(t, t.TempDir(), newClock(), nil)
	defer c.Close() //nolint:errcheck
	err := c.CheckAndRecord(context.Background(), lim(1, 48*time.Hour))
	if err == nil || errors.Is(err, ErrBudgetExceeded) {
		t.Fatalf("want a plain error, got %v", err)
	}
}

func TestRecordsFromTheFutureAreSkippedOnLoad(t *testing.T) {
	dir := t.TempDir()
	clock := newClock()
	c := openAt(t, dir, clock, nil)
	l := lim(1, time.Hour)
	_ = c.CheckAndRecord(context.Background(), l)
	_ = c.Close()
	// Rewind the clock beyond the skew allowed: the record is from the future.
	clock.Advance(-10 * time.Minute)
	var warned []string
	c = openAt(t, dir, clock, func(f string, a ...any) { warned = append(warned, fmt.Sprintf(f, a...)) })
	defer c.Close() //nolint:errcheck
	if len(warned) != 1 || !strings.Contains(warned[0], "skipped 1 unreadable") {
		t.Fatalf("warnings = %q", warned)
	}
}

func TestRetryAfterNeverExceedsTheWindow(t *testing.T) {
	dir := t.TempDir()
	clock := newClock()
	c := openAt(t, dir, clock, nil)
	defer c.Close() //nolint:errcheck
	l := lim(1, time.Minute)
	if err := c.CheckAndRecord(context.Background(), l); err != nil {
		t.Fatal(err)
	}
	// The clock moves back an hour: the record now looks to be in the future.
	clock.Advance(-time.Hour)
	var ex *ExceededError
	if err := c.CheckAndRecord(context.Background(), l); !errors.As(err, &ex) || ex.RetryAfter > time.Minute || ex.RetryAfter < time.Second {
		t.Fatalf("RetryAfter must stay within the window, got %v", err)
	}
}

// TestOverlappingLimitsNeverOvershoot has goroutines of two kinds counting
// against a shared limit and, each, a limit of their own.
func TestOverlappingLimitsNeverOvershoot(t *testing.T) {
	const sharedMax, ownMax, perKind = 30, 20, 100
	c, err := Open(t.TempDir(), Options{Retention: time.Hour, Key: testKey})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close() //nolint:errcheck
	shared := Limit{Key: Key{Actor: "alice", Rule: "default/1h"}, Max: sharedMax, Window: time.Hour}
	own := func(conn string) Limit {
		return Limit{Key: Key{Actor: "alice", Connection: conn, Rule: "r"}, Max: ownMax, Window: time.Hour}
	}
	var ok sync.Map
	var okTotal atomic.Int64
	var wg sync.WaitGroup
	start := make(chan struct{})
	for _, conn := range []string{"github", "stripe"} {
		for i := 0; i < perKind; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				if err := c.CheckAndRecord(context.Background(), own(conn), shared); err == nil {
					okTotal.Add(1)
					n, _ := ok.LoadOrStore(conn, new(atomic.Int64))
					n.(*atomic.Int64).Add(1)
				} else if !errors.Is(err, ErrBudgetExceeded) {
					t.Errorf("unexpected error: %v", err)
				}
			}()
		}
	}
	close(start)
	wg.Wait()
	if okTotal.Load() != sharedMax {
		t.Fatalf("shared limit: %d passed, want exactly %d", okTotal.Load(), sharedMax)
	}
	ok.Range(func(k, v any) bool {
		if n := v.(*atomic.Int64).Load(); n > ownMax {
			t.Errorf("%v passed %d, over its own limit of %d", k, n, ownMax)
		}
		return true
	})
}

// TestCompactionUnderLoadKeepsEveryRequest crosses the rewrite threshold while
// many goroutines record requests, then restarts and checks nothing was lost.
func TestCompactionUnderLoadKeepsEveryRequest(t *testing.T) {
	dir := t.TempDir()
	c, err := Open(dir, Options{Retention: time.Hour, Key: testKey})
	if err != nil {
		t.Fatal(err)
	}
	const workers, each = 8, minCompactLines/2 + 200
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < each; i++ {
				l := Limit{Key: Key{Actor: fmt.Sprintf("w%d", w), Connection: "c", Rule: fmt.Sprintf("r%d", i)}, Max: 1, Window: time.Hour}
				if err := c.CheckAndRecord(context.Background(), l); err != nil {
					t.Errorf("worker %d request %d: %v", w, i, err)
					return
				}
			}
		}()
	}
	wg.Wait()
	if c.baseLines == 0 {
		t.Fatal("the log was never rewritten under load")
	}
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
	if got := logLines(t, dir); got != workers*each {
		t.Fatalf("log holds %d requests, want %d", got, workers*each)
	}
	c, err = Open(dir, Options{Retention: time.Hour, Key: testKey})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close() //nolint:errcheck
	if got := liveKeys(c); got != workers*each {
		t.Fatalf("after restart %d counters, want %d", got, workers*each)
	}
}

// TestCloseRacesWithRequests closes the counter while requests are in flight:
// each one either is counted durably or fails, and nothing panics or hangs.
func TestCloseRacesWithRequests(t *testing.T) {
	for round := 0; round < 20; round++ {
		dir := t.TempDir()
		c, err := Open(dir, Options{Retention: time.Hour, Key: testKey})
		if err != nil {
			t.Fatal(err)
		}
		var accepted atomic.Int64
		var wg sync.WaitGroup
		for w := 0; w < 8; w++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for i := 0; i < 200; i++ {
					l := Limit{Key: Key{Actor: fmt.Sprintf("w%d-%d", w, i), Connection: "c", Rule: "r"}, Max: 1, Window: time.Hour}
					switch err := c.CheckAndRecord(context.Background(), l); {
					case err == nil:
						accepted.Add(1)
					case errors.Is(err, ErrClosed):
						return
					default:
						t.Errorf("unexpected error: %v", err)
						return
					}
				}
			}()
		}
		if round%2 == 0 {
			time.Sleep(time.Millisecond)
		}
		if err := c.Close(); err != nil {
			t.Fatal(err)
		}
		wg.Wait()
		c2, err := Open(dir, Options{Retention: time.Hour, Key: testKey})
		if err != nil {
			t.Fatal(err)
		}
		if got := int64(liveKeys(c2)); got != accepted.Load() {
			t.Fatalf("round %d: %d requests were accepted but %d survived the restart", round, accepted.Load(), got)
		}
		_ = c2.Close()
	}
}

// TestDirectorySyncFailureDoesNotFailOpenOrClose: the rename already happened,
// so a directory that cannot be synced is logged and nothing more.
func TestDirectorySyncFailureDoesNotFailOpenOrClose(t *testing.T) {
	dir := t.TempDir()
	var warned atomic.Int64
	c, err := Open(dir, Options{Retention: time.Hour, Key: testKey, Logf: func(string, ...any) { warned.Add(1) }})
	if err != nil {
		t.Fatal(err)
	}
	c.syncDir = func(string) error { return errors.New("injected sync failure") }
	if err := c.CheckAndRecord(context.Background(), lim(1, time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err := c.Close(); err != nil {
		t.Fatalf("Close must not fail on a directory sync error: %v", err)
	}
	if warned.Load() != 1 {
		t.Fatalf("want the failure logged once, got %d", warned.Load())
	}
	c, err = Open(dir, Options{Retention: time.Hour, Key: testKey})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close() //nolint:errcheck
	if err := c.CheckAndRecord(context.Background(), lim(1, time.Hour)); !errors.Is(err, ErrBudgetExceeded) {
		t.Fatalf("the request recorded before the failed sync must still count: %v", err)
	}
}

// TestRewriteRechecksDueAfterTakingTheLock: a caller that was told to rewrite
// but arrives during the backoff does nothing.
func TestRewriteRechecksDueAfterTakingTheLock(t *testing.T) {
	c := openAt(t, t.TempDir(), newClock(), nil)
	defer c.Close() //nolint:errcheck
	var calls atomic.Int64
	c.createTemp = func(string, string) (*os.File, error) {
		calls.Add(1)
		return nil, errors.New("injected failure")
	}
	c.compact() // not due: nothing was recorded and the period has not passed
	if calls.Load() != 0 {
		t.Fatalf("a rewrite that is not due ran %d time(s)", calls.Load())
	}
}
