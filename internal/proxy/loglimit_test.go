package proxy

import (
	"testing"
	"time"
)

func TestLogLimiterAllowsOncePerIntervalPerKey(t *testing.T) {
	now := time.Unix(1000, 0)
	l := &LogLimiter{Interval: time.Minute, Now: func() time.Time { return now }}
	if !l.Allow("a") || l.Allow("a") {
		t.Fatal("the second message with the same key inside the interval must be held back")
	}
	if !l.Allow("b") {
		t.Fatal("another key is independent")
	}
	now = now.Add(time.Minute)
	if !l.Allow("a") {
		t.Fatal("the key is allowed again after the interval")
	}
}
