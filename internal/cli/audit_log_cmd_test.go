package cli

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/keylatch/keylatch/internal/audit"
	"github.com/keylatch/keylatch/internal/crypto/envelope"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// caLogEvents appends events to the fixture's audit log through the same
// logger the CLI uses.
func caLogEvents(t *testing.T, events ...audit.Event) {
	t.Helper()
	l, cleanup, err := OpenAuditLogger()
	require.NoError(t, err)
	defer cleanup()
	for _, e := range events {
		require.NoError(t, l.Log(context.Background(), e))
	}
}

func caAuditPath() string { return os.Getenv("KEYLATCH_AUDIT_PATH") }

func caSampleEvents() []audit.Event {
	return []audit.Event{
		{Action: audit.ActionWrite, Outcome: audit.OutcomeOK, Path: caPath, Backend: "file", ServiceName: "openrouter", RuntimeMode: "cli"},
		{Action: audit.ActionRead, Outcome: audit.OutcomeDenied, Path: caPath, Backend: "file", ServiceName: "openrouter", RuntimeMode: "mcp"},
		{Action: audit.ActionRead, Outcome: audit.OutcomeOK, Path: "default/ai/anthropic/api_key", Backend: "keychain", ServiceName: "anthropic", RuntimeMode: "cli"},
	}
}

func TestAuditLoggerFailsWhenConfigDirIsAFile(t *testing.T) {
	f := caNewVault(t, envelope.XChaCha20Poly1305)
	blocker := filepath.Join(f.root, "blocker")
	require.NoError(t, os.WriteFile(blocker, nil, 0o600))
	t.Setenv("KEYLATCH_CONFIG_DIR", filepath.Join(blocker, "sub"))
	_, _, err := OpenAuditLogger()
	require.Error(t, err)
	assert.Contains(t, err.Error(), "audit: mkdir config dir")
}

func TestAuditTailShowsLastLines(t *testing.T) {
	caNewVault(t, envelope.XChaCha20Poly1305)
	caLogEvents(t, caSampleEvents()...)

	out, _, err := caRun(t, nil, "audit", "tail", "-n", "2")
	require.NoError(t, err)
	lines := strings.Split(strings.TrimSpace(out), "\n")
	require.Len(t, lines, 3)
	assert.Contains(t, lines[0], "TIMESTAMP")
	assert.Contains(t, lines[1], "denied")
	assert.Contains(t, lines[2], "keychain")
	assert.NotContains(t, out, "write")

	out, _, err = caRun(t, nil, "audit", "tail", "--json")
	require.NoError(t, err)
	lines = strings.Split(strings.TrimSpace(out), "\n")
	require.Len(t, lines, 3)
	var e audit.Event
	require.NoError(t, json.Unmarshal([]byte(lines[0]), &e))
	assert.Equal(t, audit.ActionWrite, e.Action)
	assert.Equal(t, caPath, e.Path)
}

func TestAuditSinceFiltersEvents(t *testing.T) {
	caNewVault(t, envelope.XChaCha20Poly1305)

	out, _, err := caRun(t, nil, "audit", "tail", "--since", "1h")
	require.NoError(t, err)
	assert.Contains(t, out, "No audit events in the past 1h.")

	old := audit.Event{Timestamp: time.Now().Add(-72 * time.Hour), Action: audit.ActionList, Outcome: audit.OutcomeOK, Backend: "file"}
	caLogEvents(t, append([]audit.Event{old}, caSampleEvents()...)...)

	out, _, err = caRun(t, nil, "audit", "tail", "--since", "24h")
	require.NoError(t, err)
	assert.Contains(t, out, "3 event(s) in the past 24h.")
	assert.NotContains(t, out, "list")

	out, _, err = caRun(t, nil, "audit", "tail", "--since", "7d")
	require.NoError(t, err)
	assert.Contains(t, out, "4 event(s) in the past 7d.")

	out, _, err = caRun(t, nil, "audit", "tail", "--since", "1h", "--json", "--outcome", "denied", "--provider", "FILE", "--agent", "mcp")
	require.NoError(t, err)
	lines := strings.Split(strings.TrimSpace(out), "\n")
	require.Len(t, lines, 1)
	var e audit.Event
	require.NoError(t, json.Unmarshal([]byte(lines[0]), &e))
	assert.Equal(t, audit.OutcomeDenied, e.Outcome)

	_, _, err = caRun(t, nil, "audit", "tail", "--since", "1h", "--outcome", "maybe")
	require.Error(t, err)
	assert.Contains(t, err.Error(), `invalid --outcome "maybe"`)

	_, _, err = caRun(t, nil, "audit", "tail", "--since", "soon")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "invalid duration")
}
