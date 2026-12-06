package cli_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keylatch/keylatch/internal/harness"
)

func isolatedHome(t *testing.T) string {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	for _, v := range []string{"CLAUDE_CONFIG_DIR", "CODEX_HOME", "COPILOT_HOME", "GEMINI_CLI_HOME", "XDG_CONFIG_HOME"} {
		t.Setenv(v, "")
	}
	return home
}

func readTree(t *testing.T, root string) map[string]string {
	t.Helper()
	out := map[string]string{}
	_ = filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return nil
		}
		data, err := os.ReadFile(path)
		require.NoError(t, err)
		rel, _ := filepath.Rel(root, path)
		out[filepath.ToSlash(rel)] = string(data)
		return nil
	})
	return out
}

func TestHarnessDocsMatchRegistry(t *testing.T) {
	labels := map[harness.Support]string{
		harness.SupportGuard: "guard plus detection", harness.SupportDetect: "detection only", harness.SupportLaunchOnly: "launch only",
	}
	index, err := os.ReadFile(filepath.Join("..", "..", "docs", "harnesses", "index.md"))
	require.NoError(t, err)
	pages := map[string]bool{"index.md": true, "other-tools.md": true, "host-guards.md": true}
	for _, d := range harness.All() {
		data, err := os.ReadFile(filepath.Join("..", "..", "docs", "harnesses", d.ID+".md"))
		require.NoError(t, err, "every harness has a page")
		pages[d.ID+".md"] = true
		page := strings.ReplaceAll(string(data), "\r\n", "\n")
		assert.Contains(t, page, "harness: "+d.ID)
		assert.Contains(t, page, "Support level: "+labels[d.Support], d.ID)
		assert.Contains(t, string(index), "("+d.ID+".md)", "the index links %s", d.ID)
		if d.Support == harness.SupportGuard {
			assert.Contains(t, page, d.HookDisplay(), "%s page names its hook file", d.ID)
			for _, event := range d.Hook.Events {
				assert.Contains(t, page, event, "%s page names the %s event", d.ID, event)
			}
			assert.Contains(t, page, "guard hook --harness "+d.Adapter)
			assert.Contains(t, page, filepath.ToSlash(d.MCP.File[strings.LastIndex(d.MCP.File, "/")+1:]), "%s page names its MCP file", d.ID)
		} else {
			assert.Contains(t, page, "keylatch run --agent "+d.ID)
		}
	}
	entries, err := os.ReadDir(filepath.Join("..", "..", "docs", "harnesses"))
	require.NoError(t, err)
	for _, e := range entries {
		assert.True(t, pages[e.Name()], "%s documents no harness in the registry", e.Name())
	}
}

func TestAgentInstallPartsDryRunProjectAndUninstall(t *testing.T) {
	home := isolatedHome(t)
	out, _, code := runCLI(t, "", "setup", "agent", "codex", "--mcp", "--dry-run")
	require.Equal(t, 0, code)
	assert.Contains(t, out, "[mcp_servers.keylatch]")
	assert.Empty(t, readTree(t, home))

	out, errOut, code := runCLI(t, "", "setup", "agent", "codex", "--mcp", "--rules")
	require.Equal(t, 0, code, errOut)
	assert.Contains(t, out, "MCP server written to")
	tree := readTree(t, home)
	assert.Contains(t, tree, ".codex/config.toml")
	assert.Contains(t, tree, ".codex/AGENTS.md")
	assert.NotContains(t, tree, ".codex/hooks.json", "the guard was not asked for")

	out, _, code = runCLI(t, "", "setup", "agent", "codex", "--mcp")
	require.Equal(t, 0, code)
	assert.Contains(t, out, "already installed")

	out, errOut, code = runCLI(t, "", "setup", "agent", "codex", "--remove", "--dry-run")
	require.Equal(t, 0, code, errOut)
	assert.Contains(t, out, "mcp_servers.keylatch", "the diff shows the removal")
	assert.Contains(t, readTree(t, home)[".codex/config.toml"], "mcp_servers.keylatch")

	out, errOut, code = runCLI(t, "", "setup", "agent", "codex", "--remove")
	require.Equal(t, 0, code, errOut)
	assert.Contains(t, out, "removed from Codex CLI")
	assert.NotContains(t, readTree(t, home)[".codex/config.toml"], "keylatch")
	out, _, code = runCLI(t, "", "setup", "agent", "codex", "--remove")
	assert.Equal(t, 0, code)
	assert.Contains(t, out, "No Keylatch integration found")

	proj := t.TempDir()
	t.Chdir(proj)
	_, errOut, code = runCLI(t, "", "setup", "agent", "cursor", "--project", "--guard", "--rules")
	require.Equal(t, 0, code, errOut)
	assert.Contains(t, readTree(t, proj), ".cursor/hooks.json")
	assert.Contains(t, readTree(t, proj), ".cursor/rules/keylatch.mdc")
}

func claudeSettings(t *testing.T, path string) map[string]any {
	t.Helper()
	data, err := os.ReadFile(path)
	require.NoError(t, err)
	var m map[string]any
	require.NoError(t, json.Unmarshal(data, &m))
	return m
}
