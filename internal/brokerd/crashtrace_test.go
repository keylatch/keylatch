package brokerd

import (
	"os"
	"path/filepath"
	"runtime/debug"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestTraceCrashesKeepsOnlyTheLastCrashAndSurvivesCleanRestarts(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, crashTraceName)
	// A process ends before the next one starts, which closes its crash file;
	// Windows does not let anyone write to it before that.
	end := func() { _ = debug.SetCrashOutput(nil, debug.CrashOptions{}) }
	start := func() error {
		end()
		return TraceCrashes(dir)
	}
	t.Cleanup(end)

	require.NoError(t, start())
	assert.FileExists(t, path)

	// A start after a clean run keeps no old file and leaves the file empty.
	require.NoError(t, start())
	assert.NoFileExists(t, path+".old")

	end()
	require.NoError(t, os.WriteFile(path, []byte("first"), 0o600))
	require.NoError(t, start())
	old, err := os.ReadFile(path + ".old")
	require.NoError(t, err)
	assert.Equal(t, "first", string(old))

	// Clean restarts do not push the report out.
	require.NoError(t, start())
	old, _ = os.ReadFile(path + ".old")
	assert.Equal(t, "first", string(old))

	end()
	require.NoError(t, os.WriteFile(path, []byte("second"), 0o600))
	require.NoError(t, start())
	old, _ = os.ReadFile(path + ".old")
	assert.Equal(t, "second", string(old), "only the previous report is kept")
}

func TestTraceCrashesRefusesALink(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "elsewhere")
	require.NoError(t, os.WriteFile(target, nil, 0o600))
	if err := os.Symlink(target, filepath.Join(dir, crashTraceName)); err != nil {
		t.Skip("no symbolic links here")
	}
	assert.Error(t, TraceCrashes(dir))
}
