package audit_test

import (
	"context"
	"encoding/json"
	"os"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/keylatch/keylatch/internal/audit"
)

var (
	chainSalt = func() []byte {
		b := make([]byte, 32)
		for i := range b {
			b[i] = byte(i + 3)
		}
		return b
	}()
	chainDEK = func() []byte {
		b := make([]byte, 32)
		for i := range b {
			b[i] = byte(i + 90)
		}
		return b
	}()
)

// logAt appends n events stamped at ts through a logger opened on path.
func logAt(t *testing.T, path string, dek []byte, ts time.Time, n int) {
	t.Helper()
	l, err := audit.Open(path, chainSalt, dek)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close() //nolint:errcheck // test
	for range n {
		if err := l.Log(context.Background(), audit.Event{Timestamp: ts, Action: audit.ActionRead, Outcome: audit.OutcomeOK}); err != nil {
			t.Fatal(err)
		}
	}
}

func pruneAt(t *testing.T, path string, cutoff time.Time) int {
	t.Helper()
	l, err := audit.Open(path, chainSalt, chainDEK)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close() //nolint:errcheck // test
	n, err := l.Prune(cutoff)
	if err != nil {
		t.Fatal(err)
	}
	return n
}

func verify(t *testing.T, path string) audit.ChainReport {
	t.Helper()
	r, err := audit.VerifyChain(path, chainSalt, chainDEK)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func readLines(t *testing.T, path string) []string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return strings.Split(strings.TrimRight(string(b), "\n"), "\n")
}

func writeLines(t *testing.T, path string, lines []string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
}

// prunedLog builds a log of 3 old, 2 middle and 3 new events, one hour apart in
// groups, and returns its path and the three group timestamps.
func prunedLog(t *testing.T) (path string, old, mid, recent time.Time) {
	t.Helper()
	path = auditLogPath(t, t.TempDir())
	now := time.Now()
	old, mid, recent = now.Add(-30*time.Hour), now.Add(-20*time.Hour), now.Add(-time.Hour)
	logAt(t, path, chainDEK, old, 3)
	logAt(t, path, chainDEK, mid, 2)
	logAt(t, path, chainDEK, recent, 3)
	return path, old, mid, recent
}

func TestPrunedLogVerifiesAndReportsStart(t *testing.T) {
	t.Parallel()
	path, old, _, _ := prunedLog(t)
	if n := pruneAt(t, path, old.Add(time.Hour)); n != 3 {
		t.Fatalf("pruned %d, want 3", n)
	}
	r := verify(t, path)
	if r.FirstBadLine != 0 || r.PrunedThrough != 3 || r.TotalLines != 5 || r.Verified != 5 {
		t.Fatalf("report %+v", r)
	}
	if runtime.GOOS != "windows" {
		info, err := os.Stat(audit.CheckpointPath(path))
		if err != nil || info.Mode().Perm() != 0o600 {
			t.Fatalf("checkpoint stat: %v %v", info, err)
		}
	}
	// New events continue the numbering and still verify.
	logAt(t, path, chainDEK, time.Now(), 2)
	if r := verify(t, path); r.FirstBadLine != 0 || r.PrunedThrough != 3 || r.TotalLines != 7 {
		t.Fatalf("after append: %+v", r)
	}
}

func TestTwicePrunedLogVerifies(t *testing.T) {
	t.Parallel()
	path, old, mid, _ := prunedLog(t)
	pruneAt(t, path, old.Add(time.Hour))
	if n := pruneAt(t, path, mid.Add(time.Hour)); n != 2 {
		t.Fatalf("second prune removed %d, want 2", n)
	}
	if r := verify(t, path); r.FirstBadLine != 0 || r.PrunedThrough != 5 || r.TotalLines != 3 {
		t.Fatalf("report %+v", r)
	}
}

func TestPruneEverythingKeepsNumbering(t *testing.T) {
	t.Parallel()
	path, _, _, _ := prunedLog(t)
	if n := pruneAt(t, path, time.Now().Add(time.Hour)); n != 8 {
		t.Fatalf("pruned %d, want 8", n)
	}
	if r := verify(t, path); r.TotalLines != 0 || r.FirstBadLine != 0 {
		t.Fatalf("empty log: %+v", r)
	}
	logAt(t, path, chainDEK, time.Now(), 2)
	if r := verify(t, path); r.FirstBadLine != 0 || r.PrunedThrough != 8 || r.TotalLines != 2 {
		t.Fatalf("after reopen: %+v", r)
	}
}

func TestHeadDeletedWithoutPruneFails(t *testing.T) {
	t.Parallel()
	path, _, _, _ := prunedLog(t)
	writeLines(t, path, readLines(t, path)[2:])
	r := verify(t, path)
	if r.FirstBadLine != 1 || r.FirstBadReason != "first line seq=3, want 1" || r.PrunedThrough != 0 {
		t.Fatalf("report %+v", r)
	}
}

func TestTamperedCheckpointFails(t *testing.T) {
	t.Parallel()
	for name, mutate := range map[string]func(*audit.Checkpoint){
		"seq":  func(c *audit.Checkpoint) { c.Seq++ },
		"hash": func(c *audit.Checkpoint) { c.Hash = strings.Repeat("a", 32) },
		"mac":  func(c *audit.Checkpoint) { c.MAC = strings.Repeat("b", 32) },
		"forged hash with recomputed seq": func(c *audit.Checkpoint) {
			c.Seq, c.Hash = 1, strings.Repeat("0", 32)
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			path, old, _, _ := prunedLog(t)
			pruneAt(t, path, old.Add(time.Hour))
			cp, err := audit.ReadCheckpoint(path)
			if err != nil || cp == nil {
				t.Fatal(err)
			}
			mutate(cp)
			b, _ := json.Marshal(cp)
			if err := os.WriteFile(audit.CheckpointPath(path), b, 0o600); err != nil {
				t.Fatal(err)
			}
			r := verify(t, path)
			if r.FirstBadLine != 1 || r.PrunedThrough != 0 {
				t.Fatalf("report %+v", r)
			}
		})
	}
	t.Run("unreadable", func(t *testing.T) {
		t.Parallel()
		path, old, _, _ := prunedLog(t)
		pruneAt(t, path, old.Add(time.Hour))
		if err := os.WriteFile(audit.CheckpointPath(path), []byte("{"), 0o600); err != nil {
			t.Fatal(err)
		}
		if r := verify(t, path); r.FirstBadLine != 1 {
			t.Fatalf("report %+v", r)
		}
	})
	t.Run("removed", func(t *testing.T) {
		t.Parallel()
		path, old, _, _ := prunedLog(t)
		pruneAt(t, path, old.Add(time.Hour))
		if err := os.Remove(audit.CheckpointPath(path)); err != nil {
			t.Fatal(err)
		}
		if r := verify(t, path); r.FirstBadLine != 1 || !strings.Contains(r.FirstBadReason, "want 1") {
			t.Fatalf("report %+v", r)
		}
	})
}

func TestCheckpointFromAnotherKeyFails(t *testing.T) {
	t.Parallel()
	path, old, _, _ := prunedLog(t)
	pruneAt(t, path, old.Add(time.Hour))
	other := make([]byte, 32)
	if r, err := audit.VerifyChain(path, other, nil); err != nil || r.FirstBadLine != 1 {
		t.Fatalf("other key: %+v %v", r, err)
	}
}

func TestOldCheckpointDoesNotHideLaterDeletion(t *testing.T) {
	t.Parallel()
	path, old, _, _ := prunedLog(t)
	pruneAt(t, path, old.Add(time.Hour)) // checkpoint at seq 3
	lines := readLines(t, path)
	for _, drop := range []int{1, 2, 4} {
		writeLines(t, path, lines[drop:])
		r := verify(t, path)
		if r.FirstBadLine != 1 || r.PrunedThrough != 0 {
			t.Fatalf("dropped %d more head lines: %+v", drop, r)
		}
	}
}

func TestMiddleLineDeletedAfterPruneFails(t *testing.T) {
	t.Parallel()
	path, old, _, _ := prunedLog(t)
	pruneAt(t, path, old.Add(time.Hour))
	lines := readLines(t, path)
	writeLines(t, path, append(append([]string{}, lines[:2]...), lines[3:]...))
	if r := verify(t, path); r.FirstBadLine != 3 {
		t.Fatalf("report %+v", r)
	}
}

// A crash between writing the checkpoint and swapping in the shorter log
// leaves the longer log beside the newer checkpoint.
func TestCrashBetweenCheckpointAndSwapStillVerifies(t *testing.T) {
	t.Parallel()
	path, old, mid, _ := prunedLog(t)

	before := readLines(t, path)
	pruneAt(t, path, old.Add(time.Hour))
	afterFirst := readLines(t, path)
	cpFirst, _ := os.ReadFile(audit.CheckpointPath(path))

	// First prune interrupted: the full log (seq 1 start) with the new checkpoint.
	writeLines(t, path, before)
	if r := verify(t, path); r.FirstBadLine != 0 || r.PrunedThrough != 0 {
		t.Fatalf("full log, new checkpoint: %+v", r)
	}
	// A prune run on that state completes.
	if n := pruneAt(t, path, old.Add(time.Hour)); n != 3 {
		t.Fatalf("redo pruned %d", n)
	}

	// Second prune interrupted: the first-prune log with the second checkpoint.
	pruneAt(t, path, mid.Add(time.Hour))
	writeLines(t, path, afterFirst)
	if r := verify(t, path); r.FirstBadLine != 0 || r.PrunedThrough != 3 || r.TotalLines != 5 {
		t.Fatalf("interrupted second prune: %+v", r)
	}
	// Running the prune again from that state completes and still verifies.
	if n := pruneAt(t, path, mid.Add(time.Hour)); n != 2 {
		t.Fatalf("redo second prune removed %d", n)
	}
	if r := verify(t, path); r.FirstBadLine != 0 || r.PrunedThrough != 5 {
		t.Fatalf("redo second prune: %+v", r)
	}
	// The older checkpoint alone does not vouch for the shorter log.
	if err := os.WriteFile(audit.CheckpointPath(path), cpFirst, 0o600); err != nil {
		t.Fatal(err)
	}
	if r := verify(t, path); r.FirstBadLine != 1 {
		t.Fatalf("stale checkpoint: %+v", r)
	}
}

func TestRetireLogMovesCheckpointWithTheLog(t *testing.T) {
	t.Parallel()
	path, old, _, _ := prunedLog(t)
	pruneAt(t, path, old.Add(time.Hour))
	if err := audit.RetireLog(path, 3); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(audit.CheckpointPath(path)); !os.IsNotExist(err) {
		t.Fatalf("checkpoint left behind: %v", err)
	}
	if r := verify(t, path+".1"); r.FirstBadLine != 0 || r.PrunedThrough != 3 {
		t.Fatalf("retired log: %+v", r)
	}
}

// Prune keeps a line it cannot decode and, with it, everything after it, so the
// kept lines stay one unbroken chain. (Removing the older, decodable lines
// behind an undecodable one left a gap in the chain.)
func TestPruneStopsAtUndecodableLine(t *testing.T) {
	t.Parallel()
	path := auditLogPath(t, t.TempDir())
	other := make([]byte, 32)
	old := time.Now().Add(-30 * time.Hour)
	logAt(t, path, other, old, 2) // sealed under another key: cannot be decoded
	logAt(t, path, chainDEK, old, 2)
	logAt(t, path, chainDEK, time.Now(), 1)

	if n := pruneAt(t, path, time.Now().Add(-time.Hour)); n != 0 {
		t.Fatalf("pruned %d, want 0", n)
	}
	if r, err := audit.VerifyChain(path, chainSalt, nil); err != nil || r.FirstBadLine != 0 || r.TotalLines != 5 {
		t.Fatalf("report %+v %v", r, err)
	}
	if _, err := os.Stat(audit.CheckpointPath(path)); !os.IsNotExist(err) {
		t.Fatalf("checkpoint written without a prune: %v", err)
	}
}
