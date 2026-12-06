package cli

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/keylatch/keylatch/internal/config"
	"github.com/keylatch/keylatch/internal/exitcode"
	"github.com/keylatch/keylatch/internal/llmcontext"
	"github.com/keylatch/keylatch/internal/migrate"
	"github.com/keylatch/keylatch/internal/presence/presencetest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type importReport struct {
	DryRun    bool `json:"dry_run"`
	Written   int  `json:"written"`
	Unchanged int  `json:"unchanged"`
	Failed    int  `json:"failed"`
}

func parseImportReport(t *testing.T, out string) importReport {
	t.Helper()
	i := strings.LastIndex(out, "{\n  \"dry_run\"")
	require.GreaterOrEqual(t, i, 0, out)
	var r importReport
	require.NoError(t, json.Unmarshal([]byte(out[i:]), &r), out)
	return r
}

func TestSetupVaultMoveNeedsAMap(t *testing.T) {
	newMigrateFixture(t)
	_, err := runMigrateCLI(t, "", "--to", "bw")
	requireExitCode(t, err, exitcode.UserError)
}

func TestSetupVaultMoveMakesThePlanAndImportsIt(t *testing.T) {
	f := newMigrateFixture(t)
	presencetest.Approve(t)

	out, err := runMigrateCLI(t, "", "--to", "bw", "--map", f.mapFile)
	require.NoError(t, err, out)
	assert.Contains(t, out, "planned the move of the items in")
	assert.Equal(t, 2, parseImportReport(t, out).Written)
	assert.Equal(t, importCanary, string(f.store.vals["apps/token_a"]))
	assert.Equal(t, importCanary+"-b", string(f.store.vals["apps/token_b"]))
}

func TestSetupVaultMoveWithAPlanIsIdempotent(t *testing.T) {
	f := newMigrateFixture(t)
	presencetest.Approve(t)

	out, err := runMigrateCLI(t, "", "--to", "op", "--map", f.mapFile, "--plan", f.plan)
	require.NoError(t, err, out)
	assert.Equal(t, 2, parseImportReport(t, out).Written)
	puts := f.store.puts

	out, err = runMigrateCLI(t, "", "--to", "op", "--map", f.mapFile, "--plan", f.plan)
	require.NoError(t, err, out)
	rep := parseImportReport(t, out)
	assert.Equal(t, 0, rep.Written)
	assert.Equal(t, 2, rep.Unchanged)
	assert.Equal(t, puts, f.store.puts, "an item already in place is not written again")
}

func TestSetupVaultMoveDryRunWritesNothingAndNeedsNoPresence(t *testing.T) {
	f := newMigrateFixture(t)
	presencetest.NoTerminal(t)

	out, err := runMigrateCLI(t, "", "--to", "bw", "--map", f.mapFile, "--plan", f.plan, "--dry-run")
	require.NoError(t, err, out)
	assert.True(t, parseImportReport(t, out).DryRun)
	assert.Zero(t, f.store.puts)
	assert.NotContains(t, out, importCanary, "a value must never be printed")
}

func TestSetupVaultMoveNeedsPresence(t *testing.T) {
	f := newMigrateFixture(t)
	presencetest.NoTerminal(t)

	_, err := runMigrateCLI(t, "", "--to", "bw", "--map", f.mapFile, "--plan", f.plan)
	requireExitCode(t, err, exitcode.SecurityBlock)
	assert.Zero(t, f.store.puts)
}

func TestSetupVaultMoveRefusesBadInputs(t *testing.T) {
	f := newMigrateFixture(t)
	presencetest.Approve(t)
	dir := t.TempDir()
	write := func(name, body string) string {
		p := filepath.Join(dir, name)
		require.NoError(t, os.WriteFile(p, []byte(body), 0o600))
		return p
	}
	badMap := write("bad-map.yaml", "version: 2\n")
	badPlan := write("bad-plan.json", "{")
	otherMap := write("other-map.yaml", "version: 1\nsources:\n  - {type: env-file, namespace: elsewhere, glob: \""+filepath.ToSlash(filepath.Join(f.dir, "*.env"))+"\"}\n")

	cases := []struct {
		name string
		args []string
		code int
		want string
	}{
		{"unknown target", []string{"--to", "vault", "--map", f.mapFile, "--plan", f.plan}, exitcode.UserError, "--to must be bw, op or broker"},
		{"missing plan", []string{"--to", "bw", "--map", f.mapFile, "--plan", filepath.Join(dir, "none.json")}, exitcode.UserError, "migrate import"},
		{"unparsable plan", []string{"--to", "bw", "--map", f.mapFile, "--plan", badPlan}, exitcode.UserError, "migrate plan"},
		{"missing map", []string{"--to", "bw", "--map", filepath.Join(dir, "none.yaml"), "--plan", f.plan}, exitcode.UserError, "migrate import"},
		{"invalid map", []string{"--to", "bw", "--map", badMap, "--plan", f.plan}, exitcode.UserError, "version must be 1"},
		{"plan not from this map", []string{"--to", "bw", "--map", otherMap, "--plan", f.plan}, exitcode.SecurityBlock, "not within any"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			out, err := runMigrateCLI(t, "", tc.args...)
			require.Error(t, err, out)
			requireExitCode(t, err, tc.code)
			assert.Contains(t, err.Error()+out, tc.want)
		})
	}
	assert.Zero(t, f.store.puts)
}

func TestSetupVaultMoveDryRunRefusesLookupsInAnAgentSession(t *testing.T) {
	f := newMigrateFixture(t)
	dir := t.TempDir()
	mapFile := filepath.Join(dir, "gh-map.yaml")
	require.NoError(t, os.WriteFile(mapFile, []byte("version: 1\nsources:\n  - {type: gh, namespace: apps}\n"), 0o600))
	plan := filepath.Join(dir, "plan.json")
	require.NoError(t, os.WriteFile(plan, []byte(`{"version":1,"items":[{"name":"github.com","source":"gh","ref":"gh:github.com","namespace":"apps","collection":"apps","path":"apps/github.com"}]}`), 0o600))
	t.Setenv("CLAUDECODE", "1")

	out, err := runMigrateCLI(t, "", "--to", "bw", "--map", mapFile, "--plan", plan, "--dry-run")
	requireExitCode(t, err, exitcode.SecurityBlock)
	assert.Contains(t, err.Error()+out, "needs a human")
	assert.Zero(t, f.store.puts)
}

func TestSetupVaultMoveReportsAStoreThatCannotOpen(t *testing.T) {
	f := newMigrateFixture(t)
	presencetest.Approve(t)
	openMigrateStore = func(context.Context, string, config.Config, llmcontext.Lookup) (migrate.Store, error) {
		return nil, errors.New("vault is locked")
	}
	_, err := runMigrateCLI(t, "", "--to", "bw", "--map", f.mapFile, "--plan", f.plan)
	assert.Equal(t, exitcode.BackendUnavailable, codedOf(err))
	assert.Contains(t, err.Error(), "vault is locked")
}

func TestSetupVaultMoveFailsWhenAnItemCannotBeRead(t *testing.T) {
	f := newMigrateFixture(t)
	presencetest.Approve(t)
	require.NoError(t, os.Remove(filepath.Join(f.dir, "app.env")))

	out, err := runMigrateCLI(t, "", "--to", "bw", "--map", f.mapFile, "--plan", f.plan)
	assert.Equal(t, exitcode.OperationFailed, codedOf(err))
	assert.Contains(t, err.Error(), "item(s) failed")
	_ = out
}

func TestSetupVaultMoveRecordsAManifestUnderARecoveryPassphrase(t *testing.T) {
	f := newMigrateFixture(t)
	presencetest.Approve(t)
	manifest := filepath.Join(t.TempDir(), "manifest.json")

	out, err := runMigrateCLI(t, "a long recovery passphrase\n", "--to", "bw", "--map", f.mapFile, "--plan", f.plan,
		"--manifest-out", manifest, "--passphrase-stdin")
	require.NoError(t, err, out)
	data, err := os.ReadFile(manifest)
	require.NoError(t, err)
	var m migrate.Manifest
	require.NoError(t, json.Unmarshal(data, &m))
	assert.Len(t, m.Items, 2)
	assert.NotContains(t, string(data), importCanary)
}

func TestSetupVaultMoveManifestNeedsAPassphrase(t *testing.T) {
	f := newMigrateFixture(t)
	presencetest.Approve(t)
	manifest := filepath.Join(t.TempDir(), "manifest.json")

	_, err := runMigrateCLI(t, "", "--to", "bw", "--map", f.mapFile, "--plan", f.plan, "--manifest-out", manifest, "--passphrase-stdin")
	requireExitCode(t, err, exitcode.UserError)
	assert.Contains(t, err.Error(), "recovery passphrase is required on stdin")

	prev := promptHiddenFn
	promptHiddenFn = func() ([]byte, error) { return nil, errors.New("no terminal") }
	t.Cleanup(func() { promptHiddenFn = prev })
	_, err = runMigrateCLI(t, "", "--to", "bw", "--map", f.mapFile, "--plan", f.plan, "--manifest-out", manifest)
	requireExitCode(t, err, exitcode.UserError)
	assert.Contains(t, err.Error(), "recovery passphrase is required")
	_, statErr := os.Stat(manifest)
	assert.True(t, os.IsNotExist(statErr))
}

func TestSetupVaultMoveToBrokerSendsOneRequest(t *testing.T) {
	f := newMigrateFixture(t)
	fb := &importBroker{}
	prevInstalled, prevDial, prevOpen := brokerInstalled, dialBroker, openMigrateStore
	brokerInstalled = func(llmcontext.Lookup) bool { return true }
	dialBroker = func(llmcontext.Lookup) (brokerCaller, error) { return fb, nil }
	openMigrateStore = func(_ context.Context, _ string, _ config.Config, lookup llmcontext.Lookup) (migrate.Store, error) {
		return openBrokerImportStore(lookup)
	}
	t.Cleanup(func() { brokerInstalled, dialBroker, openMigrateStore = prevInstalled, prevDial, prevOpen })
	presencetest.Approve(t)

	out, err := runMigrateCLI(t, "", "--to", "broker", "--map", f.mapFile, "--plan", f.plan)
	require.NoError(t, err, out)
	require.Len(t, fb.imports, 1)
	assert.Len(t, fb.imports[0].Items, 2)
	assert.Zero(t, f.store.puts, "the broker import must not touch another store")
}

func TestWriteOutSendsPlansToStdoutOrAnOwnerOnlyFile(t *testing.T) {
	cmd := newMigrateInventoryCmd()
	var buf strings.Builder
	cmd.SetOut(&buf)
	require.NoError(t, writeOut(cmd, "-", map[string]int{"a": 1}))
	assert.Contains(t, buf.String(), `"a": 1`)

	dest := filepath.Join(t.TempDir(), "out.json")
	require.NoError(t, writeOut(cmd, dest, map[string]int{"b": 2}))
	data, err := os.ReadFile(dest)
	require.NoError(t, err)
	assert.Contains(t, string(data), `"b": 2`)

	assert.Error(t, writeOut(cmd, filepath.Join(t.TempDir(), "missing", "out.json"), 1))
}

func TestMigrateInventoryRefusesBadMaps(t *testing.T) {
	dir := t.TempDir()
	bad := filepath.Join(dir, "bad.yaml")
	require.NoError(t, os.WriteFile(bad, []byte("version: 3\n"), 0o600))
	r := cdExec(t, newMigrateInventoryCmd(), nil, "--map", filepath.Join(dir, "none.yaml"))
	requireExitCode(t, r.e, exitcode.UserError)
	r = cdExec(t, newMigrateInventoryCmd(), nil, "--map", bad)
	requireExitCode(t, r.e, exitcode.UserError)
	assert.Contains(t, r.e.Error(), "version must be 1")
}

// codedOf is the exit code a command attached to err with withExitCode.
func codedOf(err error) int {
	var ce *codedError
	if errors.As(err, &ce) {
		return ce.code
	}
	return 0
}

func TestSetupVaultMoveReportsAManifestThatCannotBeWritten(t *testing.T) {
	f := newMigrateFixture(t)
	presencetest.Approve(t)
	manifest := filepath.Join(t.TempDir(), "missing", "manifest.json")

	out, err := runMigrateCLI(t, "a long recovery passphrase\n", "--to", "bw", "--map", f.mapFile, "--plan", f.plan,
		"--manifest-out", manifest, "--passphrase-stdin")
	require.Error(t, err, out)
	_, statErr := os.Stat(manifest)
	assert.True(t, os.IsNotExist(statErr))
}
