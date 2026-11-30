package completion

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/spf13/cobra"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestInstallWritesAScriptPerShell(t *testing.T) {
	root := &cobra.Command{Use: "keylatch"}
	root.AddCommand(&cobra.Command{Use: "run", Short: "run"})
	for _, shell := range []Shell{Bash, Zsh, Fish, PowerShell} {
		dir := filepath.Join(t.TempDir(), "completions")
		target, err := Install(shell, root, dir)
		require.NoError(t, err, shell)
		data, err := os.ReadFile(target.Path)
		require.NoError(t, err)
		assert.Contains(t, string(data), "run", shell)
		assert.NotContains(t, string(data), "keylatch completion", "the script names no removed command")
		assert.NotEmpty(t, target.Hint)
		assert.True(t, strings.HasPrefix(target.Path, dir))
	}
	_, err := Install("tcsh", root, t.TempDir())
	assert.Error(t, err)
}

func TestShellFromPath(t *testing.T) {
	assert.Equal(t, Zsh, ShellFromPath("/usr/bin/zsh"))
	assert.Equal(t, Fish, ShellFromPath("/usr/bin/fish"))
	assert.Equal(t, PowerShell, ShellFromPath("/usr/bin/pwsh"))
	assert.Equal(t, Bash, ShellFromPath(""))
}
