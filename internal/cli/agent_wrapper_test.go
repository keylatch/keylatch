package cli

import (
	"os"
	"os/exec"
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

func TestWrapperNeverReplacesTheHarness(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("scripts")
	}
	d, _ := harness.Resolve("claude-code")
	name := d.Executables[0]
	body := "\x7fELF real harness binary\x00\x01"

	t.Run("harness in the wrapper directory", func(t *testing.T) {
		home := t.TempDir()
		require.NoError(t, os.MkdirAll(wrapperDir(home), 0o755))
		real := writeExecutable(t, wrapperDir(home), name, body)
		plan := planWrapper(d, "/usr/bin/keylatch", home, real)
		require.NotEmpty(t, plan.skip)
		require.Empty(t, plan.oldTxt, "a binary is never shown as a diff")
		require.Error(t, plan.apply(real))
		got, err := os.ReadFile(real)
		require.NoError(t, err)
		require.Equal(t, body, string(got))
	})

	t.Run("wrapper path is a symlink to the harness", func(t *testing.T) {
		home, elsewhere := t.TempDir(), t.TempDir()
		require.NoError(t, os.MkdirAll(wrapperDir(home), 0o755))
		real := writeExecutable(t, elsewhere, name, body)
		link := filepath.Join(wrapperDir(home), name)
		require.NoError(t, os.Symlink(real, link))
		plan := planWrapper(d, "/usr/bin/keylatch", home, real)
		require.NotEmpty(t, plan.skip)
		require.Empty(t, plan.oldTxt)
		require.Error(t, plan.apply(real))
		got, err := os.ReadFile(real)
		require.NoError(t, err)
		require.Equal(t, body, string(got))
	})

	t.Run("a foreign file is not overwritten", func(t *testing.T) {
		home, elsewhere := t.TempDir(), t.TempDir()
		require.NoError(t, os.MkdirAll(wrapperDir(home), 0o755))
		real := writeExecutable(t, elsewhere, name, body)
		other := writeExecutable(t, wrapperDir(home), name, "#!/bin/sh\necho mine\n")
		plan := planWrapper(d, "/usr/bin/keylatch", home, real)
		require.NotEmpty(t, plan.skip)
		require.Error(t, plan.apply(real))
		got, _ := os.ReadFile(other)
		require.Equal(t, "#!/bin/sh\necho mine\n", string(got))
	})

	t.Run("a wrapper of ours is replaced through a rename", func(t *testing.T) {
		home, elsewhere := t.TempDir(), t.TempDir()
		require.NoError(t, os.MkdirAll(wrapperDir(home), 0o755))
		real := writeExecutable(t, elsewhere, name, body)
		old := writeExecutable(t, wrapperDir(home), name, wrapperScript("/old/keylatch", d.ID))
		plan := planWrapper(d, "/usr/bin/keylatch", home, real)
		require.Empty(t, plan.skip)
		require.Contains(t, plan.oldTxt, "/old/keylatch")
		require.NoError(t, plan.apply(real))
		got, _ := os.ReadFile(old)
		require.Contains(t, string(got), "/usr/bin/keylatch")
		entries, _ := os.ReadDir(wrapperDir(home))
		require.Len(t, entries, 1, "no temp file is left behind")
	})
}

func TestFindRealExecutableSkipsEmptyAndRelativePATHEntries(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("scripts")
	}
	isolatedLaunchEnv(t)
	cwd := t.TempDir()
	writeExecutable(t, cwd, "claude", "#!/bin/sh\nexit 0\n")
	t.Chdir(cwd)
	t.Setenv("PATH", string(os.PathListSeparator)+"."+string(os.PathListSeparator)+"bin")
	d, _ := harness.Resolve("claude-code")
	_, err := resolveAgentExecutable(llmcontext.DefaultLookup, d)
	require.Error(t, err)

	require.NoError(t, writeAgentRecord(llmcontext.DefaultLookup, map[string]string{"claude-code": "claude"}))
	_, err = resolveAgentExecutable(llmcontext.DefaultLookup, d)
	require.Error(t, err, "a relative recorded path is not trusted")
}

func TestAliasBodyIsSingleQuoted(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("needs sh")
	}
	self := "/opt/$HOME/`id`/\"k\\l'n/keylatch"
	t.Setenv("SHELL", "/bin/bash")
	line := detectShellProfile("/home/u").alias("claude", self, "claude-code")
	require.True(t, strings.HasPrefix(line, "alias claude='"))
	body := strings.TrimPrefix(line, "alias claude=")
	// The shell expands the alias word to the body text, then reads the body as a command line.
	words, err := exec.Command("sh", "-c", `body=`+body+`; eval "set -- $body"; printf '%s\n' "$@"`).Output()
	require.NoError(t, err)
	require.Equal(t, self+"\nrun\n--agent\nclaude-code\n--\n", string(words))
}

func TestFishAliasQuoting(t *testing.T) {
	t.Setenv("SHELL", "/usr/bin/fish")
	line := detectShellProfile("/home/u").alias("claude", `/a b/it's\k/keylatch`, "claude-code")
	require.Equal(t, `alias claude '\'/a b/it\\\'s\\\\k/keylatch\' run --agent claude-code --'`, line)
}

func TestWindowsWrapperEscapesPercentAndQuote(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("the cmd wrapper is written on Windows")
	}
	s := wrapperScript(`C:\100%\k"x\keylatch.exe`, "codex")
	require.Contains(t, s, `C:\100%%\k""x\keylatch.exe`)
}
