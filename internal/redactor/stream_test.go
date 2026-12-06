package redactor

import (
	"bytes"
	"errors"
	"strings"
	"testing"
)

func TestFlushWriterReleasesEachFrameWithoutWaiting(t *testing.T) {
	m := NewMatcher(testSecret)
	var out bytes.Buffer
	flushes := 0
	f := m.NewFlushWriter(&out, func() error { flushes++; return nil })

	for i, frame := range []string{"data: one\n\n", "data: two\r\n\r\n", "event: x\ndata: {\"a\":1}\n\n"} {
		before := out.Len()
		if _, err := f.Write([]byte(frame)); err != nil {
			t.Fatal(err)
		}
		if got := out.String()[before:]; got != frame {
			t.Fatalf("frame %d: released %q, want it whole and at once", i, got)
		}
		if flushes != i+1 {
			t.Fatalf("frame %d: %d flushes, want one per write", i, flushes)
		}
	}
}

func TestFlushWriterHoldsOnlyThePartialMatchSuffix(t *testing.T) {
	m := NewMatcher(testSecret)
	var out bytes.Buffer
	f := m.NewFlushWriter(&out, nil)
	partial := string(testSecret[:9])

	if _, err := f.Write([]byte("data: " + partial)); err != nil {
		t.Fatal(err)
	}
	if got := out.String(); got != "data: " {
		t.Fatalf("released %q; only the partial-match tail may be held", got)
	}
	// The tail turns out not to be a match: it is released with the next bytes.
	if _, err := f.Write([]byte("!\n\n")); err != nil {
		t.Fatal(err)
	}
	if got, want := out.String(), "data: "+partial+"!\n\n"; got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
}

func TestFlushWriterCloseReleasesTheHeldTail(t *testing.T) {
	m := NewMatcher(testSecret)
	var out bytes.Buffer
	flushes := 0
	f := m.NewFlushWriter(&out, func() error { flushes++; return nil })
	partial := string(testSecret[:9])

	_, _ = f.Write([]byte("tail " + partial))
	if out.String() != "tail " {
		t.Fatalf("released %q before close", out.String())
	}
	before := flushes
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	if got := out.String(); got != "tail "+partial {
		t.Fatalf("close released %q", got)
	}
	if flushes <= before {
		t.Fatal("close did not flush the released tail")
	}
}

func TestFlushWriterRedactsAndCountsMatches(t *testing.T) {
	m := NewMatcher(testSecret)
	var out bytes.Buffer
	f := m.NewFlushWriter(&out, nil)
	_, _ = f.Write([]byte("data: " + string(testSecret) + "\n\n"))
	_ = f.Close()
	if got, want := out.String(), "data: "+Marker+"\n\n"; got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
	if f.Matches() != 1 {
		t.Fatalf("matches = %d, want 1", f.Matches())
	}
}

func TestFlushWriterReportsFlushError(t *testing.T) {
	boom := errors.New("client gone")
	f := NewMatcher(testSecret).NewFlushWriter(&bytes.Buffer{}, func() error { return boom })
	if _, err := f.Write([]byte("x")); !errors.Is(err, boom) {
		t.Fatalf("write error = %v, want the flush error", err)
	}
}

func TestFlushWriterWithoutSecretsPassesThroughAndFlushes(t *testing.T) {
	var out strings.Builder
	flushes := 0
	f := NewMatcher().NewFlushWriter(&out, func() error { flushes++; return nil })
	_, _ = f.Write([]byte("data: hi\n\n"))
	if out.String() != "data: hi\n\n" || flushes != 1 {
		t.Fatalf("out %q flushes %d", out.String(), flushes)
	}
}
