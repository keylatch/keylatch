package cli

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestCCAgentSetup_ClaudeCodeWritesSettings(t *testing.T) {
	ccEnv(t)
	home := os.Getenv("HOME")
	settings := filepath.Join(home, ".claude.json")

	diffOut, _, err := ccRun(t, "", "setup", "agent", "claude-code", "--diff")
	if err != nil {
		t.Fatalf("agent setup --diff: %v", err)
	}
	if !strings.Contains(diffOut, "+++ "+settings+" (after install)") {
		t.Fatalf("diff before setup should announce new files: %q", diffOut)
	}
	if _, err := os.Stat(settings); !os.IsNotExist(err) {
		t.Fatalf("--diff must not write files (stat err %v)", err)
	}

	dryOut, _, err := ccRun(t, "", "setup", "agent", "claude-code", "--dry-run")
	if err != nil {
		t.Fatalf("agent setup --dry-run: %v", err)
	}
	if strings.Contains(dryOut, "Written:") {
		t.Fatalf("--dry-run reported writes: %q", dryOut)
	}
	if _, err := os.Stat(settings); !os.IsNotExist(err) {
		t.Fatalf("--dry-run must not write files (stat err %v)", err)
	}

	out, _, err := ccRun(t, "", "setup", "agent", "claude-code", "--mode", "")
	if err != nil {
		t.Fatalf("agent setup: %v", err)
	}
	if !strings.Contains(out, "MCP server written to: "+settings) {
		t.Fatalf("setup output = %q", out)
	}
	data, err := os.ReadFile(settings)
	if err != nil {
		t.Fatalf("settings.json not written: %v", err)
	}
	var parsed map[string]any
	if err := json.Unmarshal(data, &parsed); err != nil {
		t.Fatalf("settings.json invalid: %v", err)
	}
	if !strings.Contains(string(data), "keylatch") {
		t.Fatalf("settings.json lacks keylatch entry: %s", data)
	}
	if runtime.GOOS != "windows" {
		if info, err := os.Stat(settings); err != nil || info.Mode().Perm() != 0o600 {
			t.Fatalf("settings.json mode = %v, %v", info.Mode().Perm(), err)
		}
	}

	again, _, err := ccRun(t, "", "setup", "agent", "claude-code", "--diff")
	if err != nil {
		t.Fatalf("agent setup --diff after setup: %v", err)
	}
	if !strings.Contains(again, "MCP server already installed in: "+settings) {
		t.Fatalf("diff after setup reports changes: %q", again)
	}
}
