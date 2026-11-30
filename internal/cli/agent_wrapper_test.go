package cli

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/keylatch/keylatch/internal/harness"
	"github.com/keylatch/keylatch/internal/llmcontext"
	"github.com/stretchr/testify/require"
)

func writeExecutable(t *testing.T, dir, name, body string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	require.NoError(t, os.WriteFile(p, []byte(body), 0o755))
	return p
}

func TestResolveAgentExecutableSkipsKeylatchWrappers(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("scripts")
	}
	isolatedLaunchEnv(t)
	wrapperDir, realDir := t.TempDir(), t.TempDir()
	writeExecutable(t, wrapperDir, "claude", wrapperScript("/usr/bin/keylatch", "claude-code"))
	real := writeExecutable(t, realDir, "claude", "#!/bin/sh\nexit 0\n")
	// The wrapper's directory comes first: resolution must still land on the real binary.
	t.Setenv("PATH", wrapperDir+string(os.PathListSeparator)+realDir)

	d, ok := harness.Resolve("claude-code")
	require.True(t, ok)
	got, err := resolveAgentExecutable(llmcontext.DefaultLookup, d)
	require.NoError(t, err)
	require.Equal(t, real, got)
}

func TestRecordedAgentPathWinsAndNeverNamesAWrapper(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("scripts")
	}
	isolatedLaunchEnv(t)
	dir := t.TempDir()
	recorded := writeExecutable(t, dir, "claude-real", "#!/bin/sh\nexit 0\n")
	wrapper := writeExecutable(t, dir, "claude-wrapper", wrapperScript("/usr/bin/keylatch", "claude-code"))
	t.Setenv("PATH", t.TempDir())
	d, _ := harness.Resolve("claude-code")

	require.NoError(t, writeAgentRecord(llmcontext.DefaultLookup, map[string]string{"claude-code": recorded}))
	got, err := resolveAgentExecutable(llmcontext.DefaultLookup, d)
	require.NoError(t, err)
	require.Equal(t, recorded, got)

	require.NoError(t, writeAgentRecord(llmcontext.DefaultLookup, map[string]string{"claude-code": wrapper}))
	_, err = resolveAgentExecutable(llmcontext.DefaultLookup, d)
	require.Error(t, err, "a recorded wrapper must not be started")
}

func TestManagedBlockIsIdempotentAndRemovable(t *testing.T) {
	line := `alias claude="'/usr/bin/keylatch' run --agent claude-code --"`
	block := managedBlock("claude-code", line)
	once := withBlock("export A=1\n", "claude-code", block)
	twice := withBlock(once, "claude-code", block)
	require.Equal(t, once, twice)
	require.Contains(t, once, "export A=1\n")
	require.Equal(t, "export A=1\n", withoutBlock(once, "claude-code"))
	require.Equal(t, "export A=1\n", withoutBlock("export A=1\n", "claude-code"))
}

func TestUnifiedAddShowsOnlyTheChange(t *testing.T) {
	diff := unifiedAdd("/h/.bashrc", "a\n", "a\nb\n")
	require.Contains(t, diff, "+b")
	require.False(t, strings.Contains(diff, "+a"))
}

func TestWrapperScriptRunsTheAgentThroughKeylatch(t *testing.T) {
	s := wrapperScript("/opt/kl dir/keylatch", "codex")
	require.Contains(t, s, wrapperMarker)
	require.Contains(t, s, "run --agent codex --")
}
