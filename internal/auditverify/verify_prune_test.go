package auditverify_test

import (
	"bytes"
	"context"
	"errors"
	"os"
	"testing"
	"time"

	"github.com/keylatch/keylatch/internal/audit"
	"github.com/keylatch/keylatch/internal/auditverify"
)

func prunedBytes(t *testing.T) (logBytes, checkpoint, salt []byte) {
	t.Helper()
	path := auditDir(t)
	salt, dek := testSalt(7), testDEK(9)
	l, err := audit.Open(path, salt, dek)
	if err != nil {
		t.Fatal(err)
	}
	old, now := time.Now().Add(-48*time.Hour), time.Now()
	for i, ts := range []time.Time{old, old, old, now, now} {
		if err := l.Log(context.Background(), audit.Event{Timestamp: ts, Action: audit.ActionRead, Outcome: audit.OutcomeOK}); err != nil {
			t.Fatalf("log %d: %v", i, err)
		}
	}
	if n, err := l.Prune(time.Now().Add(-time.Hour)); err != nil || n != 3 {
		t.Fatalf("prune: %d %v", n, err)
	}
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	logBytes, err = os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	checkpoint, err = os.ReadFile(audit.CheckpointPath(path))
	if err != nil {
		t.Fatal(err)
	}
	return logBytes, checkpoint, salt
}

func TestVerifyWithCheckpointAcceptsPrunedLog(t *testing.T) {
	logBytes, cp, salt := prunedBytes(t)
	if err := auditverify.VerifyWithCheckpoint(logBytes, salt, cp); err != nil {
		t.Fatalf("pruned log with its checkpoint: %v", err)
	}
	if err := auditverify.Verify(logBytes, salt); !errors.Is(err, auditverify.ErrChainCorrupted) {
		t.Fatalf("pruned log without a checkpoint: %v", err)
	}
	if err := auditverify.VerifyWithCheckpoint(logBytes, testSalt(8), cp); !errors.Is(err, auditverify.ErrChainCorrupted) {
		t.Fatalf("other key: %v", err)
	}
}

func TestVerifyWithCheckpointRejectsMismatches(t *testing.T) {
	logBytes, cp, salt := prunedBytes(t)
	for name, c := range map[string][]byte{
		"tampered seq": bytes.Replace(cp, []byte(`"seq":3`), []byte(`"seq":2`), 1),
		"garbage":      []byte("not json"),
	} {
		if err := auditverify.VerifyWithCheckpoint(logBytes, salt, c); !errors.Is(err, auditverify.ErrChainCorrupted) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// One more head line deleted: the checkpoint no longer lines up.
	rest := logBytes[bytes.IndexByte(logBytes, '\n')+1:]
	if err := auditverify.VerifyWithCheckpoint(rest, salt, cp); !errors.Is(err, auditverify.ErrChainCorrupted) {
		t.Errorf("extra head line deleted: %v", err)
	}
}
