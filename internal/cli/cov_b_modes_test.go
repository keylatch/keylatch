package cli

// Coverage for modes_cmd.go. Hermetic: no network, no OS keychain.

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

func TestModesCmd_Text(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("KEYLATCH_CONFIG_DIR", dir)

	root := NewRootCommand()
	var out bytes.Buffer
	root.SetOut(&out)
	root.SetErr(bytes.NewBuffer(nil))
	root.SetArgs([]string{"help", "modes"})

	_ = root.Execute()

	output := out.String()
	if !strings.Contains(output, "gateway") {
		t.Errorf("expected 'gateway' in modes output, got:\n%s", output)
	}
}

func TestModesCmd_MintedPointsToPlaceholderSessions(t *testing.T) {
	t.Setenv("KEYLATCH_CONFIG_DIR", t.TempDir())

	root := NewRootCommand()
	var out bytes.Buffer
	root.SetOut(&out)
	root.SetErr(bytes.NewBuffer(nil))
	root.SetArgs([]string{"help", "modes"})
	_ = root.Execute()
	var minted string
	for _, line := range strings.Split(out.String(), "\n") {
		if strings.HasPrefix(line, "minted") {
			minted = line
		}
	}
	if !strings.Contains(minted, "placeholder sessions") || !strings.Contains(minted, "keylatchd") {
		t.Errorf("minted row must say credentials come through placeholder sessions served by keylatchd: %q", minted)
	}

	for _, m := range mintedEntries(t) {
		if m.Requires != "keylatchd serve" || !strings.Contains(m.UseWhen, "placeholder sessions") {
			t.Errorf("minted entry = %+v", m)
		}
	}
}

func mintedEntries(t *testing.T) []ModeEntry {
	t.Helper()
	cmd := newModesCmd()
	cmd.SilenceUsage, cmd.SilenceErrors = true, true
	var out bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetErr(bytes.NewBuffer(nil))
	cmd.SetArgs([]string{"--json"})
	_ = cmd.Execute()
	var doc struct {
		Modes []ModeEntry `json:"modes"`
	}
	if err := json.Unmarshal(out.Bytes(), &doc); err != nil {
		t.Fatalf("modes --json: %v\n%s", err, out.String())
	}
	var res []ModeEntry
	for _, m := range doc.Modes {
		if m.Name == "minted" {
			res = append(res, m)
		}
	}
	if len(res) != 1 {
		t.Fatalf("want one minted entry, got %d", len(res))
	}
	return res
}
