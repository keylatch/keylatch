package audit

import (
	"context"
	"os"
	"testing"
)

// A write that failed part way leaves a last line with no newline. Reopening
// the log keeps those bytes aside, cuts the log back to its last complete
// line, and the chain carries on from there.
func TestOpenRecoversFromAnIncompleteLastLine(t *testing.T) {
	l, path, salt := openSmallLog(t, 1<<20, 3)
	for range 3 {
		if err := l.Log(context.Background(), Event{Action: ActionRead, Outcome: OutcomeOK}); err != nil {
			t.Fatal(err)
		}
	}
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	complete, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	torn := []byte("eyJzZXEiOjQsInByZXYiOiJh")
	if err := os.WriteFile(path, append(append([]byte{}, complete...), torn...), 0o600); err != nil {
		t.Fatal(err)
	}

	dek := make([]byte, 32)
	for i := range dek {
		dek[i] = byte(i + 50)
	}
	l2, err := Open(path, salt, dek)
	if err != nil {
		t.Fatalf("Open after a torn write: %v", err)
	}
	t.Cleanup(func() { _ = l2.Close() })
	if err := l2.Log(context.Background(), Event{Action: ActionRead, Outcome: OutcomeOK}); err != nil {
		t.Fatal(err)
	}
	if err := l2.Close(); err != nil {
		t.Fatal(err)
	}

	kept, err := os.ReadFile(path + tornSuffix)
	if err != nil {
		t.Fatalf("the incomplete line was not kept: %v", err)
	}
	if string(kept) != string(torn)+"\n" {
		t.Fatalf("kept %q, want %q", kept, string(torn)+"\n")
	}
	report, err := VerifyChain(path, salt, dek)
	if err != nil {
		t.Fatalf("chain after recovery: %v", err)
	}
	if report.TotalLines != 4 || report.Verified != 4 || report.FirstBadLine != 0 {
		t.Fatalf("chain after recovery: %+v, want 4 verified lines", report)
	}
}

func TestOpenLeavesACompleteLogAlone(t *testing.T) {
	l, path, _ := openSmallLog(t, 1<<20, 3)
	if err := l.Log(context.Background(), Event{Action: ActionRead, Outcome: OutcomeOK}); err != nil {
		t.Fatal(err)
	}
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	if err := trimTornTail(path); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path + tornSuffix); !os.IsNotExist(err) {
		t.Fatalf("a complete log produced %s: %v", tornSuffix, err)
	}
}

func TestLastLineEndAcrossChunks(t *testing.T) {
	f, err := os.CreateTemp(t.TempDir(), "log")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	data := append([]byte("first\n"), make([]byte, 10000)...)
	if _, err := f.Write(data); err != nil {
		t.Fatal(err)
	}
	got, err := lastLineEnd(f, int64(len(data)))
	if err != nil {
		t.Fatal(err)
	}
	if got != 6 {
		t.Fatalf("lastLineEnd = %d, want 6", got)
	}
	none, err := lastLineEnd(f, 5)
	if err != nil || none != 0 {
		t.Fatalf("no newline: got %d, %v", none, err)
	}
}
