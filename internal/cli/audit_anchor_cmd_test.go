package cli

import (
	"bytes"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/keylatch/keylatch/internal/audit"
	"github.com/keylatch/keylatch/internal/paths"
)

func runAuditCmd(t *testing.T, args ...string) (string, error) {
	t.Helper()
	root := NewRootCommand()
	var out bytes.Buffer
	root.SetOut(&out)
	root.SetErr(&out)
	root.SetArgs(append([]string{"audit"}, args...))
	err := root.Execute()
	return out.String(), err
}

func writeAuditEvents(t *testing.T, n int) {
	t.Helper()
	l, cleanup, err := OpenAuditLogger()
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	for range n {
		if err := l.Log(t.Context(), audit.Event{Action: audit.ActionRun, Outcome: audit.OutcomeOK, Extra: map[string]any{"connection": "c"}}); err != nil {
			t.Fatal(err)
		}
	}
}

func TestExportCommandRoundTrip(t *testing.T) {
	bootstrapForAudit(t)
	writeAuditEvents(t, 4)

	out, err := runAuditCmd(t, "export", "--format", "jsonl", "--since", time.Now().Add(-time.Hour).UTC().Format(time.RFC3339))
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	lines := strings.Split(strings.TrimSpace(out), "\n")
	if len(lines) != 4 {
		t.Fatalf("exported %d lines, want 4:\n%s", len(lines), out)
	}
	var first audit.ExportedEvent
	if err := json.Unmarshal([]byte(lines[0]), &first); err != nil || first.Seq != 1 || first.Event.Action != audit.ActionRun {
		t.Fatalf("first line %q: %v", lines[0], err)
	}
	if out, err := runAuditCmd(t, "verify"); err != nil {
		t.Fatalf("verify after export: %v\n%s", err, out)
	}
	if _, err := runAuditCmd(t, "export", "--format", "csv"); err == nil {
		t.Fatal("csv export accepted")
	}
}

func TestPruneThenExportAndVerify(t *testing.T) {
	bootstrapForAudit(t)
	l, cleanup, err := OpenAuditLogger()
	if err != nil {
		t.Fatal(err)
	}
	old := time.Now().AddDate(0, 0, -400)
	for range 3 {
		if err := l.Log(t.Context(), audit.Event{Timestamp: old, Action: audit.ActionRun, Outcome: audit.OutcomeOK}); err != nil {
			t.Fatal(err)
		}
	}
	cleanup()
	writeAuditEvents(t, 2)

	if out, err := runAuditCmd(t, "export", "--prune"); err != nil {
		t.Fatalf("export --prune: %v\n%s", err, out)
	}
	out, err := runAuditCmd(t, "export")
	if err != nil {
		t.Fatalf("export after prune: %v\n%s", err, out)
	}
	lines := strings.Split(strings.TrimSpace(out), "\n")
	var first audit.ExportedEvent
	if len(lines) != 2 || json.Unmarshal([]byte(lines[0]), &first) != nil || first.Seq != 4 {
		t.Fatalf("export after prune:\n%s", out)
	}
	out, err = runAuditCmd(t, "verify")
	if err != nil {
		t.Fatalf("verify after prune: %v\n%s", err, out)
	}
	for _, want := range []string{"total_lines: 2", "chain_ok: true", "starts_after_prune: seq 3"} {
		if !strings.Contains(out, want) {
			t.Errorf("verify output lacks %q:\n%s", want, out)
		}
	}
	if out, err := runAuditCmd(t, "verify", "--json"); err != nil || !strings.Contains(out, `"starts_after_prune_seq":3`) {
		t.Fatalf("verify --json: %v\n%s", err, out)
	}

	// Without the checkpoint the shortened log no longer verifies.
	if err := os.Remove(audit.CheckpointPath(paths.Audit(os.Getenv))); err != nil {
		t.Fatal(err)
	}
	if out, err := runAuditCmd(t, "verify"); err == nil || !strings.Contains(out+err.Error(), "want 1") {
		t.Fatalf("verify without checkpoint: %v\n%s", err, out)
	}
}
