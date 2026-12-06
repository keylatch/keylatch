package cli_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keylatch/keylatch/internal/llmcontext"
	"github.com/keylatch/keylatch/internal/paths"
	"github.com/keylatch/keylatch/internal/presence/presencetest"
)

func TestAgentInstallNeedsAHarnessName(t *testing.T) {
	isolatedHome(t)
	_, errOut, code := runCLI(t, "", "setup", "agent")
	assert.Equal(t, 1, code)
	assert.Contains(t, errOut, "name a harness (one of")
	assert.Contains(t, errOut, "or use --all")

	_, errOut, code = runCLI(t, "", "setup", "agent", "codex", "--all")
	assert.Equal(t, 1, code)
	assert.Contains(t, errOut, "name a harness or use --all, not both")
}

func TestAgentInstallAllFindsNothingOnAnEmptyMachine(t *testing.T) {
	isolatedHome(t)
	t.Setenv("PATH", t.TempDir())
	_, errOut, code := runCLI(t, "", "setup", "agent", "--all", "--mcp")
	assert.Equal(t, 1, code)
	assert.Contains(t, errOut, "no supported agent harness was found on this machine")
}

func TestAgentInstallAllInstallsIntoDetectedHarnesses(t *testing.T) {
	home := isolatedHome(t)
	t.Setenv("PATH", t.TempDir())
	require.NoError(t, os.MkdirAll(filepath.Join(home, ".codex"), 0o700))

	out, errOut, code := runCLI(t, "", "setup", "agent", "--all", "--mcp")
	require.Equal(t, 0, code, errOut)
	assert.Contains(t, out, "MCP server written to")
	assert.Contains(t, out, "To verify: keylatch doctor --agents")
	assert.Contains(t, readTree(t, home), ".codex/config.toml")

	out, errOut, code = runCLI(t, "", "setup", "agent", "--all", "--remove")
	require.Equal(t, 0, code, errOut)
	assert.Contains(t, out, "removed from Codex CLI")
}

func TestAgentInstallRefusesFlagsThatDoNotApply(t *testing.T) {
	isolatedHome(t)
	for name, c := range map[string]struct {
		args []string
		want string
	}{
		"config dir on another harness": {[]string{"codex", "--mcp", "--config-dir", "/tmp/x"}, "--config-dir applies to claude-code only"},
		"proxy without a url":           {[]string{"codex", "--mcp", "--mcp-proxy", "github"}, `use <connection>=<url>`},
		"proxy without the mcp part":    {[]string{"codex", "--guard", "--mcp-proxy", "github=https://mcp.example/x"}, "--mcp-proxy writes the MCP configuration"},
	} {
		_, errOut, code := runCLI(t, "", append([]string{"setup", "agent"}, c.args...)...)
		assert.Equal(t, 1, code, name)
		assert.Contains(t, errOut, c.want, name)
	}
}

func TestAgentInstallRegistersAnMCPProxyWithoutItsToken(t *testing.T) {
	home := isolatedHome(t)
	_, errOut, code := runCLI(t, "", "setup", "agent", "codex", "--mcp", "--mcp-proxy", "github=https://mcp.example/github")
	require.Equal(t, 0, code, errOut)
	cfg := readTree(t, home)[".codex/config.toml"]
	assert.Contains(t, cfg, "https://mcp.example/github")
}

func TestAgentInstallSavesABackupOfAnExistingFile(t *testing.T) {
	home := isolatedHome(t)
	require.NoError(t, os.MkdirAll(filepath.Join(home, ".codex"), 0o700))
	require.NoError(t, os.WriteFile(filepath.Join(home, ".codex", "config.toml"), []byte("model = \"x\"\n"), 0o600))

	out, errOut, code := runCLI(t, "", "setup", "agent", "codex", "--mcp")
	require.Equal(t, 0, code, errOut)
	assert.Contains(t, out, "previous file saved as")
	tree := readTree(t, home)
	assert.Contains(t, tree[".codex/config.toml"], `model = "x"`, "other keys are kept")
	assert.Contains(t, tree[".codex/config.toml.keylatch.bak"], `model = "x"`)
}

func TestAgentInstallGuardNotesWhatTheReadDeniesCover(t *testing.T) {
	home := isolatedHome(t)
	out, errOut, code := runCLI(t, "", "setup", "agent", "claude-code", "--guard", "--sandbox")
	require.Equal(t, 0, code, errOut)
	assert.Contains(t, out, "State read denies added to Claude Code's settings")
	assert.Contains(t, out, "Hook and Sandbox settings")
	assert.Contains(t, readTree(t, home), ".claude/settings.json")

	proj := t.TempDir()
	t.Chdir(proj)
	out, errOut, code = runCLI(t, "", "setup", "agent", "claude-code", "--guard", "--project")
	require.Equal(t, 0, code, errOut)
	assert.Contains(t, out, "Project scope: only home-relative (~/...) entries were written.")

	out, errOut, code = runCLI(t, "", "setup", "agent", "codex", "--guard")
	require.Equal(t, 0, code, errOut)
	assert.Contains(t, out, "State read denies: not supported for codex")

	out, errOut, code = runCLI(t, "", "setup", "agent", "cursor", "--guard")
	require.Equal(t, 0, code, errOut)
	assert.Contains(t, out, "Cursor does not currently enforce a beforeReadFile deny")
	assert.Contains(t, out, ".cursorignore")
}

func TestAgentInstallLaunchOnlyHarnessEditsNothing(t *testing.T) {
	home := isolatedHome(t)
	out, errOut, code := runCLI(t, "", "setup", "agent", "aider")
	require.Equal(t, 0, code, errOut)
	assert.Contains(t, out, "has no hook mechanism, so Keylatch edits none of its files.")
	assert.Contains(t, out, "keylatch run --agent aider")
	assert.Empty(t, readTree(t, home))

	out, errOut, code = runCLI(t, "", "setup", "agent", "aider", "--remove")
	require.Equal(t, 0, code, errOut)
	assert.Contains(t, out, "nothing to remove; Keylatch edits none of its files.")
}

func TestAgentUninstallIsHumanOnly(t *testing.T) {
	home := isolatedHome(t)
	_, errOut, code := runCLI(t, "", "setup", "agent", "codex", "--mcp")
	require.Equal(t, 0, code, errOut)

	presencetest.NoTerminal(t)
	_, errOut, code = runCLI(t, "", "setup", "agent", "codex", "--remove")
	assert.Equal(t, 2, code, errOut)
	assert.Contains(t, errOut, "needs a human at an interactive terminal")
	assert.Contains(t, readTree(t, home)[".codex/config.toml"], "mcp_servers.keylatch", "a refused uninstall removes nothing")
}

func TestSetupAgentPresetWritesItsConfigAndShowsInstructions(t *testing.T) {
	home := isolatedHome(t)
	out, errOut, code := runCLI(t, "", "setup", "agent", "openhands", "--dry-run")
	require.Equal(t, 0, code, errOut)
	assert.Contains(t, out, "# Keylatch Integration")
	assert.Empty(t, readTree(t, home), "a dry run writes nothing")

	out, errOut, code = runCLI(t, "", "setup", "agent", "openhands", "--diff")
	require.Equal(t, 0, code, errOut)
	assert.Contains(t, out, "No changes.")

	out, errOut, code = runCLI(t, "", "setup", "agent", "openhands")
	require.Equal(t, 0, code, errOut)
	assert.Contains(t, out, "Written: ${HOME}/.openhands/config.json")
	assert.Contains(t, readTree(t, home), ".openhands/config.json")
}

func TestAgentRemoveTakesOutTheSandboxAndDenyEntriesTheInstallAdded(t *testing.T) {
	home := isolatedHome(t)
	settings := filepath.Join(home, ".claude", "settings.json")
	require.NoError(t, os.MkdirAll(filepath.Dir(settings), 0o700))
	require.NoError(t, os.WriteFile(settings, []byte(`{"sandbox":{"network":{"allowUnixSockets":["/run/user/1000/mine.sock"]}},"permissions":{"deny":["Read(~/mine)"]}}`), 0o600))

	_, errOut, code := runCLI(t, "", "setup", "agent", "claude-code", "--guard", "--sandbox")
	require.Equal(t, 0, code, errOut)
	broker := paths.BrokerSocket(llmcontext.DefaultLookup)
	installed := readTree(t, home)[".claude/settings.json"]
	if runtime.GOOS == "windows" {
		// Windows reaches the broker through a named pipe, which no sandbox
		// setting names, so the install adds no socket entry.
		require.NotContains(t, allowedSockets(t, installed), broker, "a named pipe is not a socket entry")
	} else {
		require.Contains(t, allowedSockets(t, installed), broker, "the install allowed the broker's socket")
	}
	require.Contains(t, installed, ".keylatch")
	require.Contains(t, readTree(t, home), ".claude/settings.json.keylatch.denies.json")

	// No part is named: the whole install is removed, the socket allowance too.
	_, errOut, code = runCLI(t, "", "setup", "agent", "claude-code", "--remove")
	require.Equal(t, 0, code, errOut)
	tree := readTree(t, home)
	assert.NotContains(t, allowedSockets(t, tree[".claude/settings.json"]), broker)
	assert.NotContains(t, tree[".claude/settings.json"], "keylatch")
	assert.Contains(t, allowedSockets(t, tree[".claude/settings.json"]), "/run/user/1000/mine.sock", "the user's own entry stays")
	assert.Contains(t, tree[".claude/settings.json"], "Read(~/mine)")
	assert.NotContains(t, tree, ".claude/settings.json.keylatch.denies.json")
}

func TestAgentRemoveKeepsWhatTheUserSetBeforeTheInstall(t *testing.T) {
	home := isolatedHome(t)
	settings := filepath.Join(home, ".claude", "settings.json")
	require.NoError(t, os.MkdirAll(filepath.Dir(settings), 0o700))
	mine := paths.BrokerSocket(llmcontext.DefaultLookup)
	doc, err := json.Marshal(map[string]any{"sandbox": map[string]any{"network": map[string]any{
		"allowAllUnixSockets": true, "allowLocalBinding": true, "allowUnixSockets": []string{mine, "/run/other.sock"},
	}}})
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(settings, doc, 0o600))

	_, errOut, code := runCLI(t, "", "setup", "agent", "claude-code", "--guard", "--sandbox")
	require.Equal(t, 0, code, errOut)
	_, errOut, code = runCLI(t, "", "setup", "agent", "claude-code", "--remove")
	require.Equal(t, 0, code, errOut)

	var got struct {
		Sandbox struct {
			Network struct {
				AllowAll bool     `json:"allowAllUnixSockets"`
				Binding  bool     `json:"allowLocalBinding"`
				Sockets  []string `json:"allowUnixSockets"`
			} `json:"network"`
		} `json:"sandbox"`
	}
	require.NoError(t, json.Unmarshal([]byte(readTree(t, home)[".claude/settings.json"]), &got))
	assert.True(t, got.Sandbox.Network.AllowAll, "allowAllUnixSockets was the user's before the install")
	assert.True(t, got.Sandbox.Network.Binding)
	assert.Contains(t, got.Sandbox.Network.Sockets, mine, "a socket the user allowed by hand stays")
	assert.Contains(t, got.Sandbox.Network.Sockets, "/run/other.sock")
}

// allowedSockets returns sandbox.network.allowUnixSockets from a Claude Code
// settings document.
func allowedSockets(t *testing.T, doc string) []string {
	t.Helper()
	var got struct {
		Sandbox struct {
			Network struct {
				Sockets []string `json:"allowUnixSockets"`
			} `json:"network"`
		} `json:"sandbox"`
	}
	require.NoError(t, json.Unmarshal([]byte(doc), &got))
	return got.Sandbox.Network.Sockets
}
