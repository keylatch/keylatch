package oskeystore

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestBoundedReturnsTheResult(t *testing.T) {
	v, err := bounded(context.Background(), func() ([]byte, error) { return []byte("v"), nil }, zero)
	if err != nil || string(v) != "v" {
		t.Fatalf("%q, %v", v, err)
	}
	boom := errors.New("boom")
	if _, err := bounded(context.Background(), func() (int, error) { return 0, boom }, func(int) {}); !errors.Is(err, boom) {
		t.Fatalf("err = %v", err)
	}
}

func TestBoundedDropsALateResult(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	release := make(chan struct{})
	late := make([]byte, 3)
	dropped := make(chan []byte, 1)
	go func() {
		time.Sleep(10 * time.Millisecond)
		cancel()
	}()
	_, err := bounded(ctx, func() ([]byte, error) {
		<-release
		copy(late, "abc")
		return late, nil
	}, func(b []byte) { zero(b); dropped <- b })
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v", err)
	}
	close(release)
	select {
	case b := <-dropped:
		if string(b) != "\x00\x00\x00" {
			t.Fatalf("late result not zeroed: %q", b)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("late result never discarded")
	}
}

func TestBoundedRefusesACancelledContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	called := false
	if _, err := bounded(ctx, func() (int, error) { called = true; return 0, nil }, func(int) {}); err == nil || called {
		t.Fatalf("err = %v, called = %v", err, called)
	}
}

func TestBoundedOwningLetsTheCallerZeroAfterATimeout(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	secret := []byte("secret-value")
	release := make(chan struct{})
	seen := make(chan string, 1)
	_, err := boundedOwning(ctx, secret, func(owned []byte) (struct{}, error) {
		<-release
		seen <- string(owned)
		return struct{}{}, nil
	}, func(struct{}) {})
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("err = %v", err)
	}
	zero(secret)
	close(release)
	select {
	case got := <-seen:
		if got != "secret-value" {
			t.Fatalf("the call saw %q after the caller zeroed its buffer", got)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("the call never ran")
	}
	waitNoneStuck(t)
}

func TestBoundedOwningZeroesItsCopyWhenTheCallEnds(t *testing.T) {
	var kept []byte
	_, err := boundedOwning(context.Background(), []byte("abc"), func(owned []byte) (int, error) {
		kept = owned
		return 0, nil
	}, func(int) {})
	if err != nil || string(kept) != "\x00\x00\x00" {
		t.Fatalf("err = %v, copy = %q", err, kept)
	}
}

func TestBoundedOwningRefusesACancelledContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := boundedOwning(ctx, []byte("x"), func([]byte) (int, error) { t.Fatal("ran"); return 0, nil }, func(int) {}); err == nil {
		t.Fatal("no error")
	}
}

// waitNoneStuck waits until every call a test gave up on has returned, so the next test starts with none stuck.
func waitNoneStuck(t *testing.T) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for stuck.Load() > 0 {
		if time.Now().After(deadline) {
			t.Fatal("a call the test gave up on never returned")
		}
		time.Sleep(time.Millisecond)
	}
}

func TestBoundedRefusesEveryCallWhileOneItGaveUpOnIsStillRunning(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	release := make(chan struct{})
	_, err := bounded(ctx, func() (int, error) { <-release; return 0, nil }, func(int) {})
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("err = %v", err)
	}

	ran := false
	start := time.Now()
	_, err = bounded(context.Background(), func() (int, error) { ran = true; return 0, nil }, func(int) {})
	if !errors.Is(err, ErrBusy) || ran {
		t.Fatalf("err = %v, ran = %v: a call made while another is stuck must fail without running", err, ran)
	}
	if time.Since(start) > time.Second {
		t.Fatal("the refusal waited instead of failing at once")
	}
	if _, err := boundedOwning(context.Background(), []byte("x"), func([]byte) (int, error) { ran = true; return 0, nil }, func(int) {}); !errors.Is(err, ErrBusy) || ran {
		t.Fatalf("owning call: err = %v, ran = %v", err, ran)
	}

	close(release)
	waitNoneStuck(t)
	if v, err := bounded(context.Background(), func() (int, error) { return 7, nil }, func(int) {}); err != nil || v != 7 {
		t.Fatalf("after the stuck call returned: %d, %v", v, err)
	}
}
