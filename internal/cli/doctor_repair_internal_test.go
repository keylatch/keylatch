package cli

// Internal test package so the tests can reach runDoctorRepair and the
// repairableChecks/repairs tables.

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"io"
	"strings"
	"sync"
	"testing"

	"github.com/keylatch/keylatch/internal/doctor"
	"github.com/keylatch/keylatch/internal/llmcontext"
	"github.com/stretchr/testify/assert"
)

var noEnv = func(string) string { return "" }

// withMockedStdin temporarily replaces the shared readLine() scanner with
// one reading from input, restoring it on test cleanup.
func withMockedStdin(t *testing.T, input string) {
	t.Helper()
	oldScannerFn := stdinScannerFn
	t.Cleanup(func() {
		stdinScannerFn = oldScannerFn
		scannerOnce = &sync.Once{}
		sharedScanner = nil
	})
	scannerOnce = &sync.Once{}
	sharedScanner = nil
	stdinScannerFn = func() *bufio.Scanner {
		return bufio.NewScanner(strings.NewReader(input))
	}
}

// registerRepair adds a repairable check for one test.
func registerRepair(t *testing.T, name string, fn func(ctx context.Context, stdout, stderr io.Writer, env llmcontext.Lookup) error) {
	t.Helper()
	repairableChecks[name] = "Repair " + name + "?"
	repairs[name] = fn
	t.Cleanup(func() {
		delete(repairableChecks, name)
		delete(repairs, name)
	})
}

func TestRunDoctorRepair_HealthyCheck_Skipped(t *testing.T) {
	report := doctor.Report{Checks: []doctor.Status{{Name: "bootstrap.keyring", OK: true}}}

	var stdout, stderr bytes.Buffer
	got := runDoctorRepair(context.Background(), &stdout, &stderr, report, noEnv, true)

	assert.Empty(t, stdout.String())
	assert.Empty(t, stderr.String())
	assert.Equal(t, report, got, "healthy-only report must be returned unchanged")
}

func TestRunDoctorRepair_NonRepairableCheck_PrintsTheFixHint(t *testing.T) {
	report := doctor.Report{Checks: []doctor.Status{
		{Name: "backend.file", OK: false, Detail: "vault_dir not found", Fix: "Run `keylatch setup` to create the vault directory."},
		{Name: "backend.kek", OK: true, Warn: true},
	}}

	var stdout, stderr bytes.Buffer
	got := runDoctorRepair(context.Background(), &stdout, &stderr, report, noEnv, true)

	assert.Contains(t, stdout.String(), "[no automated repair] backend.file: run: Run `keylatch setup`")
	assert.Contains(t, stdout.String(), "[no automated repair] backend.kek\n")
	assert.Empty(t, stderr.String())
	assert.Equal(t, report, got, "no repair attempted -> report unchanged")
}

func TestRunDoctorRepair_DeclinedPromptSkipsTheRepair(t *testing.T) {
	withMockedStdin(t, "n\n")
	called := false
	registerRepair(t, "test.check", func(context.Context, io.Writer, io.Writer, llmcontext.Lookup) error {
		called = true
		return nil
	})
	report := doctor.Report{Checks: []doctor.Status{{Name: "test.check", OK: true, Warn: true}}}

	var stdout, stderr bytes.Buffer
	got := runDoctorRepair(context.Background(), &stdout, &stderr, report, noEnv, false)

	assert.False(t, called)
	assert.Contains(t, stdout.String(), "Repair test.check? [y/N]:")
	assert.Contains(t, stdout.String(), "skipped test.check")
	assert.Equal(t, report, got)
}

func TestRunDoctorRepair_FailedRepairIsReportedNotFatal(t *testing.T) {
	registerRepair(t, "test.check", func(context.Context, io.Writer, io.Writer, llmcontext.Lookup) error {
		return errors.New("boom")
	})
	report := doctor.Report{Checks: []doctor.Status{{Name: "test.check", OK: true, Warn: true}}}

	var stdout, stderr bytes.Buffer
	got := runDoctorRepair(context.Background(), &stdout, &stderr, report, noEnv, true)

	assert.Contains(t, stderr.String(), "repair test.check failed: boom")
	assert.NotContains(t, stdout.String(), "repaired test.check")
	assert.Equal(t, report, got, "failed repair -> no re-run")
}

func TestRunDoctorRepair_ConfirmedRepairRerunsDoctor(t *testing.T) {
	withMockedStdin(t, "y\n")
	registerRepair(t, "test.check", func(context.Context, io.Writer, io.Writer, llmcontext.Lookup) error { return nil })
	dir := t.TempDir()
	env := func(k string) string {
		if k == "KEYLATCH_CONFIG_DIR" {
			return dir
		}
		return ""
	}
	report := doctor.Report{Checks: []doctor.Status{{Name: "test.check", OK: true, Warn: true}}}

	var stdout, stderr bytes.Buffer
	got := runDoctorRepair(context.Background(), &stdout, &stderr, report, env, false)

	assert.Contains(t, stdout.String(), "repaired test.check")
	assert.NotEqual(t, report, got, "the report is the fresh doctor run")
}
