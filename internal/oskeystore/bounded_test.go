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
