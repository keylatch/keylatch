package budget

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

var testKey = []byte("test counter key")

type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func newClock() *fakeClock { return &fakeClock{t: time.Unix(1_700_000_000, 0)} }

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

func openAt(t *testing.T, dir string, clock *fakeClock, logf func(string, ...any)) *Counter {
	t.Helper()
	c, err := Open(dir, Options{Retention: 24 * time.Hour, Now: clock.Now, Logf: logf, Key: testKey})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	return c
}

func lim(max int, window time.Duration) Limit {
	return Limit{Key: Key{Actor: "alice", Connection: "github", Rule: "r1"}, Max: max, Window: window}
}

func TestSlidingWindowIsExact(t *testing.T) {
	clock := newClock()
	c := openAt(t, t.TempDir(), clock, nil)
	defer c.Close() //nolint:errcheck
	ctx := context.Background()
	l := lim(3, time.Hour)

	// Requests at 0, 20 and 40 minutes fill the window.
	for i := 0; i < 3; i++ {
		if err := c.CheckAndRecord(ctx, l); err != nil {
			t.Fatalf("request %d: %v", i, err)
		}
		clock.Advance(20 * time.Minute)
	}
	// At 60 minutes the first request leaves exactly now: one slot is free.
	if err := c.CheckAndRecord(ctx, l); err != nil {
		t.Fatalf("slot freed by the oldest request: %v", err)
	}
	// Window now holds 20, 40, 60: full until minute 80.
	err := c.CheckAndRecord(ctx, l)
	var ex *ExceededError
	if !errors.As(err, &ex) || !errors.Is(err, ErrBudgetExceeded) {
		t.Fatalf("want ExceededError, got %v", err)
	}
	if ex.RetryAfter != 20*time.Minute {
		t.Fatalf("RetryAfter = %s, want 20m", ex.RetryAfter)
	}
	// A fixed window would have reset at minute 60; the sliding one stays full
	// until the 20 minute request leaves.
	clock.Advance(19*time.Minute + 59*time.Second)
	if err := c.CheckAndRecord(ctx, l); err == nil {
		t.Fatal("window must still be full one second before the oldest leaves")
	}
	clock.Advance(time.Second)
	if err := c.CheckAndRecord(ctx, l); err != nil {
		t.Fatalf("after the oldest left: %v", err)
	}
}

func TestRetryAfterRoundsUpAndIsAtLeastOneSecond(t *testing.T) {
	clock := newClock()
	c := openAt(t, t.TempDir(), clock, nil)
	defer c.Close() //nolint:errcheck
	ctx := context.Background()
	l := lim(1, time.Hour)
	if err := c.CheckAndRecord(ctx, l); err != nil {
		t.Fatal(err)
	}
	clock.Advance(time.Hour - 1500*time.Millisecond)
	var ex *ExceededError
	if err := c.CheckAndRecord(ctx, l); !errors.As(err, &ex) {
		t.Fatalf("got %v", err)
	}
	if ex.RetryAfter != 2*time.Second {
		t.Fatalf("1.5s rounds up to 2s, got %s", ex.RetryAfter)
	}
	clock.Advance(1400 * time.Millisecond)
	if err := c.CheckAndRecord(ctx, l); !errors.As(err, &ex) || ex.RetryAfter != time.Second {
		t.Fatalf("100ms left must report 1s, got %v", err)
	}
}

func TestKeysAreIndependent(t *testing.T) {
	c := openAt(t, t.TempDir(), newClock(), nil)
	defer c.Close() //nolint:errcheck
	ctx := context.Background()
	a := lim(1, time.Hour)
	b := a
	b.Key.Actor = "bob"
	d := a
	d.Key.Connection = "stripe"
	e := a
	e.Window = 2 * time.Hour
	for name, l := range map[string]Limit{"a": a, "other actor": b, "other connection": d, "other window": e} {
		if err := c.CheckAndRecord(ctx, l); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
	}
	if err := c.CheckAndRecord(ctx, a); err == nil {
		t.Fatal("same key must be limited")
	}
}

func TestMultipleLimitsAreAllOrNothing(t *testing.T) {
	c := openAt(t, t.TempDir(), newClock(), nil)
	defer c.Close() //nolint:errcheck
	ctx := context.Background()
	hour := Limit{Key: Key{Actor: "alice", Rule: "default/1h"}, Max: 5, Window: time.Hour}
	rule := lim(1, time.Hour)
	if err := c.CheckAndRecord(ctx, rule, hour); err != nil {
		t.Fatal(err)
	}
	var ex *ExceededError
	if err := c.CheckAndRecord(ctx, rule, hour); !errors.As(err, &ex) || ex.Limit.Key.Rule != "r1" {
		t.Fatalf("got %v", err)
	}
	// The refused request must not have used a slot of the hourly default.
	for i := 0; i < 4; i++ {
		if err := c.CheckAndRecord(ctx, hour); err != nil {
			t.Fatalf("default slot %d was spent by a refused request: %v", i, err)
		}
	}
	if err := c.CheckAndRecord(ctx, hour); err == nil {
		t.Fatal("default should now be full")
	}
}

func TestCountsSurviveRestart(t *testing.T) {
	dir := t.TempDir()
	clock := newClock()
	c := openAt(t, dir, clock, nil)
	ctx := context.Background()
	l := lim(3, time.Hour)
	for i := 0; i < 3; i++ {
		if err := c.CheckAndRecord(ctx, l); err != nil {
			t.Fatal(err)
		}
		clock.Advance(time.Minute)
	}
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}

	c = openAt(t, dir, clock, nil)
	defer c.Close() //nolint:errcheck
	var ex *ExceededError
	if err := c.CheckAndRecord(ctx, l); !errors.As(err, &ex) {
		t.Fatalf("a restart must not reset the window: %v", err)
	}
	if ex.RetryAfter != 57*time.Minute {
		t.Fatalf("RetryAfter = %s, want 57m", ex.RetryAfter)
	}
}

func TestCountsSurviveACrashWithoutClose(t *testing.T) {
	dir := t.TempDir()
	clock := newClock()
	c := openAt(t, dir, clock, nil)
	l := lim(2, time.Hour)
	for i := 0; i < 2; i++ {
		if err := c.CheckAndRecord(context.Background(), l); err != nil {
			t.Fatal(err)
		}
	}
	// Simulate a killed process: release the lock without compacting.
	_ = c.file.Close()
	_ = c.lock.Close()

	c = openAt(t, dir, clock, nil)
	defer c.Close() //nolint:errcheck
	if err := c.CheckAndRecord(context.Background(), l); err == nil {
		t.Fatal("requests appended before the crash must be counted")
	}
}

func TestExpiredRequestsAreDroppedOnLoad(t *testing.T) {
	dir := t.TempDir()
	clock := newClock()
	c := openAt(t, dir, clock, nil)
	l := lim(1, time.Hour)
	if err := c.CheckAndRecord(context.Background(), l); err != nil {
		t.Fatal(err)
	}
	_ = c.Close()
	clock.Advance(25 * time.Hour)
	c = openAt(t, dir, clock, nil)
	defer c.Close() //nolint:errcheck
	if err := c.CheckAndRecord(context.Background(), l); err != nil {
		t.Fatalf("an expired request must not count: %v", err)
	}
	data, _ := os.ReadFile(filepath.Join(dir, logName))
	if got := strings.Count(string(data), "\n"); got != 1 {
		t.Fatalf("log should hold 1 record after compaction, has %d", got)
	}
}

func TestCorruptLogKeepsReadableRecordsAndSaysSo(t *testing.T) {
	dir := t.TempDir()
	clock := newClock()
	c := openAt(t, dir, clock, nil)
	l := lim(3, time.Hour)
	ctx := context.Background()
	for i := 0; i < 2; i++ {
		if err := c.CheckAndRecord(ctx, l); err != nil {
			t.Fatal(err)
		}
	}
	_ = c.Close()

	path := filepath.Join(dir, logName)
	data, _ := os.ReadFile(path)
	// A garbage line in the middle and a record cut short at the end.
	corrupt := string(data) + "not a record\n" + strings.SplitN(string(data), "\n", 2)[0][:20]
	if err := os.WriteFile(path, []byte(corrupt), 0o600); err != nil {
		t.Fatal(err)
	}

	var warned []string
	c = openAt(t, dir, clock, func(f string, a ...any) { warned = append(warned, fmt.Sprintf(f, a...)) })
	defer c.Close() //nolint:errcheck
	if len(warned) != 1 || !strings.Contains(warned[0], "skipped 2 unreadable") {
		t.Fatalf("want one warning naming 2 records, got %q", warned)
	}
	if err := c.CheckAndRecord(ctx, l); err != nil {
		t.Fatalf("one slot is left: %v", err)
	}
	if err := c.CheckAndRecord(ctx, l); err == nil {
		t.Fatal("the two readable records must still count: the corrupt log must not reset the window")
	}
}

func TestOpenFailsClosedWhenStateCannotBeUsed(t *testing.T) {
	parent := t.TempDir()
	file := filepath.Join(parent, "file")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(filepath.Join(file, "budgets"), Options{Retention: time.Hour}); err == nil {
		t.Fatal("a state directory that cannot be created must fail Open")
	}
	if _, err := Open(t.TempDir(), Options{}); err == nil {
		t.Fatal("zero retention must fail Open")
	}
}

func TestSecondWriterIsRefused(t *testing.T) {
	dir := t.TempDir()
	c := openAt(t, dir, newClock(), nil)
	_, err := Open(dir, Options{Retention: time.Hour})
	if err == nil || !strings.Contains(err.Error(), "in use by another keylatch process") {
		t.Fatalf("want in-use error, got %v", err)
	}
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
	c2, err := Open(dir, Options{Retention: time.Hour})
	if err != nil {
		t.Fatalf("after Close the directory is free: %v", err)
	}
	_ = c2.Close()
}

func TestStateIsPrivate(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("permission bits are not enforced on windows")
	}
	dir := filepath.Join(t.TempDir(), "budgets")
	c := openAt(t, dir, newClock(), nil)
	defer c.Close() //nolint:errcheck
	if err := c.CheckAndRecord(context.Background(), lim(1, time.Hour)); err != nil {
		t.Fatal(err)
	}
	for path, want := range map[string]os.FileMode{dir: 0o700, filepath.Join(dir, logName): 0o600, filepath.Join(dir, lockName): 0o600} {
		st, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if st.Mode().Perm() != want {
			t.Errorf("%s mode %04o, want %04o", path, st.Mode().Perm(), want)
		}
	}
}

func TestLogIsCompactedWhileRunning(t *testing.T) {
	dir := t.TempDir()
	clock := newClock()
	c := openAt(t, dir, clock, nil)
	defer c.Close() //nolint:errcheck
	l := lim(1, time.Second)
	for i := 0; i < minCompactLines+10; i++ {
		clock.Advance(2 * time.Second)
		if err := c.CheckAndRecord(context.Background(), l); err != nil {
			t.Fatal(err)
		}
	}
	data, _ := os.ReadFile(filepath.Join(dir, logName))
	if n := strings.Count(string(data), "\n"); n > 20 {
		t.Fatalf("log holds %d records, want it compacted", n)
	}
}

func TestClosedCounterRefuses(t *testing.T) {
	c := openAt(t, t.TempDir(), newClock(), nil)
	_ = c.Close()
	if err := c.CheckAndRecord(context.Background(), lim(1, time.Hour)); !errors.Is(err, ErrClosed) {
		t.Fatalf("got %v", err)
	}
	if err := c.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}
}

func TestRejectsInvalidLimit(t *testing.T) {
	c := openAt(t, t.TempDir(), newClock(), nil)
	defer c.Close() //nolint:errcheck
	for _, l := range []Limit{lim(0, time.Hour), lim(1, 0)} {
		if err := c.CheckAndRecord(context.Background(), l); err == nil || errors.Is(err, ErrBudgetExceeded) {
			t.Fatalf("limit %+v: want a plain error, got %v", l, err)
		}
	}
}

// TestConcurrentRequestsNeverOvershoot fires many goroutines at one key and
// requires that exactly Max are let through.
func TestConcurrentRequestsNeverOvershoot(t *testing.T) {
	const max, callers = 25, 400
	c, err := Open(t.TempDir(), Options{Retention: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close() //nolint:errcheck
	l := lim(max, time.Hour)
	var ok, denied atomic.Int64
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := 0; i < callers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			switch err := c.CheckAndRecord(context.Background(), l); {
			case err == nil:
				ok.Add(1)
			case errors.Is(err, ErrBudgetExceeded):
				denied.Add(1)
			default:
				t.Errorf("unexpected error: %v", err)
			}
		}()
	}
	close(start)
	wg.Wait()
	if ok.Load() != max || denied.Load() != callers-max {
		t.Fatalf("allowed %d denied %d, want %d and %d", ok.Load(), denied.Load(), max, callers-max)
	}
}
