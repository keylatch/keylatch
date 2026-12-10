package proxy

import (
	"bytes"
	"log/slog"
	"strings"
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

func TestLogSelectionRefusalTruncatesTheHost(t *testing.T) {
	var buf bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&buf, nil)))
	t.Cleanup(func() { slog.SetDefault(prev) })
	s := &Server{GitHub: &GitHubSet{}}
	s.logSelectionRefusal(RefusalUnknownInstallation, strings.Repeat("h", 5000))
	if buf.Len() == 0 || buf.Len() > 1000 {
		t.Fatalf("the guest-controlled host must be cut short; log is %d bytes", buf.Len())
	}
}
