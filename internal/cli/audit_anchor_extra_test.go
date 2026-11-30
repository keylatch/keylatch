package cli

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keylatch/keylatch/internal/audit"
	"github.com/keylatch/keylatch/internal/config"
	"github.com/keylatch/keylatch/internal/crypto/envelope"
	"github.com/keylatch/keylatch/internal/exitcode"
	"github.com/keylatch/keylatch/internal/paths"
)

func logThreeEvents(t *testing.T) {
	t.Helper()
	caLogEvents(t, caSampleEvents()...)
}

// writeAnchorFile records the head of the audit log the way an operator keeps it.
func writeAnchorFile(t *testing.T) string {
	t.Helper()
	keys, err := auditKeysForRead("test")
	require.NoError(t, err)
	defer keys.zero()
	head, err := audit.ReadHead(paths.Audit(os.Getenv), keys.seed)
	require.NoError(t, err)
	require.EqualValues(t, 3, head.Seq)
	data, err := json.Marshal(head)
	require.NoError(t, err)
	p := filepath.Join(t.TempDir(), "anchor.json")
	require.NoError(t, os.WriteFile(p, data, 0o600))
	return p
}

func TestAuditVerify_AnchorDetectsTruncation(t *testing.T) {
	caNewVault(t, envelope.XChaCha20Poly1305)
	logThreeEvents(t)

	out, _, err := caRun(t, nil, "audit", "verify")
	require.NoError(t, err)
	assert.Contains(t, out, "total_lines: 3")
	assert.Contains(t, out, "chain_ok: true")
	assert.NotContains(t, out, "anchor_ok")

	anchorFile := writeAnchorFile(t)

	out, _, err = caRun(t, nil, "audit", "verify", "--anchor", anchorFile)
	require.NoError(t, err)
	assert.Contains(t, out, "anchor_ok: true")

	out, _, err = caRun(t, nil, "audit", "verify", "--anchor", anchorFile, "--json")
	require.NoError(t, err)
	var res map[string]any
	require.NoError(t, json.Unmarshal([]byte(out), &res))
	assert.Equal(t, true, res["anchor_ok"])
	assert.Equal(t, true, res["chain_ok"])

	// Drop the last entry: the chain still verifies, the anchor no longer is in it.
	raw, err := os.ReadFile(caAuditPath())
	require.NoError(t, err)
	lines := strings.Split(strings.TrimRight(string(raw), "\n"), "\n")
	require.Len(t, lines, 3)
	require.NoError(t, os.WriteFile(caAuditPath(), []byte(strings.Join(lines[:2], "\n")+"\n"), 0o600))

	out, _, err = caRun(t, nil, "audit", "verify", "--anchor", anchorFile, "--json")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "audit anchor check failed")
	require.NoError(t, json.Unmarshal([]byte(out), &res))
	assert.Equal(t, false, res["anchor_ok"])
	assert.NotEmpty(t, res["anchor_error"])
	assert.Equal(t, true, res["chain_ok"])

	_, _, err = caRun(t, nil, "audit", "verify", "--anchor", anchorFile)
	require.Error(t, err)
}

func TestAuditVerify_ReportsABrokenChainAndSkipsTheAnchorCheck(t *testing.T) {
	caNewVault(t, envelope.XChaCha20Poly1305)
	logThreeEvents(t)
	raw, err := os.ReadFile(caAuditPath())
	require.NoError(t, err)
	lines := strings.Split(strings.TrimRight(string(raw), "\n"), "\n")
	lines[0], lines[1] = lines[1], lines[0]
	require.NoError(t, os.WriteFile(caAuditPath(), []byte(strings.Join(lines, "\n")+"\n"), 0o600))

	out, _, err := caRun(t, nil, "audit", "verify", "--json", "--anchor", filepath.Join(t.TempDir(), "never-read.json"))
	require.Error(t, err)
	assert.Contains(t, err.Error(), "audit chain integrity failure at line")
	var res map[string]any
	require.NoError(t, json.Unmarshal([]byte(out), &res))
	assert.Equal(t, false, res["chain_ok"])
	assert.NotZero(t, res["first_bad_line"])
	assert.NotEmpty(t, res["reason"])
	assert.NotContains(t, res, "anchor_ok", "the anchor is not consulted once the chain is broken")

	out, _, err = caRun(t, nil, "audit", "verify")
	require.Error(t, err)
	assert.NotContains(t, out, "chain_ok: true")
}

func TestAuditVerify_RefusesUnusableAnchorFiles(t *testing.T) {
	caNewVault(t, envelope.XChaCha20Poly1305)
	logThreeEvents(t)
	dir := t.TempDir()
	write := func(name, body string) string {
		p := filepath.Join(dir, name)
		require.NoError(t, os.WriteFile(p, []byte(body), 0o600))
		return p
	}
	for name, tc := range map[string]struct{ path, want string }{
		"missing":   {filepath.Join(dir, "absent.json"), "read anchor"},
		"not json":  {write("bad.json", "head: 3"), "parse anchor"},
		"no entry":  {write("empty.json", `{"seq":0,"hash":""}`), "anchor names no entry"},
		"no hash":   {write("nohash.json", `{"seq":2}`), "anchor names no entry"},
		"other key": {write("key.json", `{"seq":3,"hash":"00","key_id":"someone-else"}`), "different key"},
	} {
		t.Run(name, func(t *testing.T) {
			_, _, err := caRun(t, nil, "audit", "verify", "--anchor", tc.path)
			require.Error(t, err)
			assert.Contains(t, err.Error(), tc.want)
		})
	}
}

func TestAuditCommands_FailWhenTheKeyMaterialIsGone(t *testing.T) {
	f := caNewVault(t, envelope.XChaCha20Poly1305)
	logThreeEvents(t)

	require.NoError(t, os.Remove(f.krPath))
	for _, args := range [][]string{{"audit", "verify"}, {"audit", "export"}} {
		_, _, err := caRun(t, nil, args...)
		require.Error(t, err, "%v", args)
		assert.Contains(t, err.Error(), "load keys", "%v", args)
	}

	blocker := filepath.Join(f.root, "blocker")
	require.NoError(t, os.WriteFile(blocker, nil, 0o600))
	t.Setenv("KEYLATCH_AUDIT_SALT_PATH", filepath.Join(blocker, "salt"))
	for _, args := range [][]string{{"audit", "verify"}} {
		_, _, err := caRun(t, nil, args...)
		require.Error(t, err, "%v", args)
		assert.Contains(t, err.Error(), "load salt", "%v", args)
	}
}

func TestAuditExport_RefusalsAndFileOutput(t *testing.T) {
	f := caNewVault(t, envelope.XChaCha20Poly1305)
	logThreeEvents(t)

	_, _, err := caRun(t, nil, "audit", "export", "--until", "yesterday")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "--until must be RFC3339")
	assert.Equal(t, exitcode.UserError, caExitCode(err))

	_, _, err = caRun(t, nil, "audit", "export", "--since", "2020-01-01")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "--since must be RFC3339")

	_, _, err = caRun(t, nil, "audit", "export", "--output", filepath.Join(f.root, "no-such-dir", "out.jsonl"))
	require.Error(t, err)
	assert.Contains(t, err.Error(), "audit export:")

	outFile := filepath.Join(f.root, "export.jsonl")
	out, _, err := caRun(t, nil, "audit", "export", "--output", outFile,
		"--since", time.Now().Add(-time.Hour).UTC().Format(time.RFC3339), "--until", time.Now().Add(time.Hour).UTC().Format(time.RFC3339))
	require.NoError(t, err)
	assert.Empty(t, out, "the events go to the file, not stdout")
	data, err := os.ReadFile(outFile)
	require.NoError(t, err)
	assert.Len(t, strings.Split(strings.TrimSpace(string(data)), "\n"), 3)
	if runtime.GOOS != "windows" {
		st, err := os.Stat(outFile)
		require.NoError(t, err)
		assert.Equal(t, os.FileMode(0o600), st.Mode().Perm())
	}

	caSetLLMSession(t)
	_, _, err = caRun(t, nil, "audit", "export")
	require.Error(t, err)
	assert.Equal(t, exitcode.SecurityBlock, caExitCode(err))
}

func TestAuditExportPrune_RemovesEntriesPastRetention(t *testing.T) {
	caNewVault(t, envelope.XChaCha20Poly1305)
	old := audit.Event{Timestamp: time.Now().Add(-400 * 24 * time.Hour), Action: audit.ActionList, Outcome: audit.OutcomeOK, Backend: "file"}
	caLogEvents(t, append([]audit.Event{old}, caSampleEvents()...)...)

	out, _, err := caRun(t, nil, "audit", "export", "--prune")
	require.NoError(t, err)
	assert.Contains(t, out, "audit prune: removed 1 entries older than 365 days")

	n, err := runAuditRetentionSweep(365)
	require.NoError(t, err)
	assert.Zero(t, n, "nothing is left past retention")

	tail, _, err := caRun(t, nil, "audit", "tail", "--since", "7d", "--json")
	require.NoError(t, err)
	assert.Len(t, strings.Split(strings.TrimSpace(tail), "\n"), 3, "the recent entries stay")
}

func TestAuditRetention_ConfigDecidesTheCutoff(t *testing.T) {
	f := caNewVault(t, envelope.XChaCha20Poly1305)
	cfg := config.Default()
	cfg.Backend, cfg.DataDir = "file", f.vaultDir
	cfg.Audit.RetainDays = 30
	require.NoError(t, config.Save(paths.Config(os.Getenv), cfg))
	assert.Equal(t, 30, loadRetentionDays(paths.Config(os.Getenv)))
	assert.Equal(t, audit.DefaultRetentionDays, loadRetentionDays(filepath.Join(f.root, "absent.json")))

	old := audit.Event{Timestamp: time.Now().Add(-40 * 24 * time.Hour), Action: audit.ActionList, Outcome: audit.OutcomeOK, Backend: "file"}
	caLogEvents(t, append([]audit.Event{old}, caSampleEvents()...)...)
	out, _, err := caRun(t, nil, "audit", "export", "--prune")
	require.NoError(t, err)
	assert.Contains(t, out, "audit prune: removed 1 entries older than 30 days")
}

func TestAuditRetentionSweep_DefaultsAndOpenFailure(t *testing.T) {
	f := caNewVault(t, envelope.XChaCha20Poly1305)
	old := audit.Event{Timestamp: time.Now().Add(-40 * 24 * time.Hour), Action: audit.ActionList, Outcome: audit.OutcomeOK, Backend: "file"}
	caLogEvents(t, append([]audit.Event{old}, caSampleEvents()...)...)

	n, err := runAuditRetentionSweep(0)
	require.NoError(t, err)
	assert.Equal(t, 1, n, "a non-positive period falls back to 30 days")
	n, err = runAuditRetentionSweep(30)
	require.NoError(t, err)
	assert.Zero(t, n)

	blocker := filepath.Join(f.root, "blocker")
	require.NoError(t, os.WriteFile(blocker, nil, 0o600))
	t.Setenv("KEYLATCH_CONFIG_DIR", filepath.Join(blocker, "sub"))
	_, err = runAuditRetentionSweep(30)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "audit: mkdir config dir")
	for _, args := range [][]string{{"audit", "tail"}, {"audit", "tail", "--since", "1h"}, {"audit", "export", "--prune"}} {
		_, _, err := caRun(t, nil, args...)
		require.Error(t, err, "%v", args)
	}
}

func TestAuditTail_AFilterWithoutSinceLooksAtThePastDay(t *testing.T) {
	caNewVault(t, envelope.XChaCha20Poly1305)
	old := audit.Event{Timestamp: time.Now().Add(-72 * time.Hour), Action: audit.ActionRead, Outcome: audit.OutcomeDenied, Backend: "file"}
	caLogEvents(t, append([]audit.Event{old}, caSampleEvents()...)...)

	out, _, err := caRun(t, nil, "audit", "tail", "--outcome", "denied")
	require.NoError(t, err)
	assert.Contains(t, out, "1 event(s) in the past 24h.", "the three-day-old denial is outside the window")
}

func TestAuditPrune_DaysFlagOverridesRetentionAndReportsTheOutcome(t *testing.T) {
	f := caNewVault(t, envelope.XChaCha20Poly1305)
	old := audit.Event{Timestamp: time.Now().Add(-10 * 24 * time.Hour), Action: audit.ActionList, Outcome: audit.OutcomeOK, Backend: "file"}
	caLogEvents(t, append([]audit.Event{old}, caSampleEvents()...)...)

	res := cdExec(t, newAuditRetentionCmd(), nil, "--days", "30")
	require.NoError(t, res.e)
	assert.Contains(t, res.out, "audit prune: nothing to prune")

	res = cdExec(t, newAuditRetentionCmd(), nil, "--days", "7")
	require.NoError(t, res.e)
	assert.Contains(t, res.out, "audit prune: removed 1 entries older than 7 days")

	blocker := filepath.Join(f.root, "blocker")
	require.NoError(t, os.WriteFile(blocker, nil, 0o600))
	t.Setenv("KEYLATCH_CONFIG_DIR", filepath.Join(blocker, "sub"))
	res = cdExec(t, newAuditRetentionCmd(), nil, "--days", "7")
	require.Error(t, res.e)
	assert.Contains(t, res.e.Error(), "audit: mkdir config dir")
}
