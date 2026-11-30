package cli

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/keylatch/keylatch/internal/audit"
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
