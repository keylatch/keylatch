package cli

// Coverage for modes_cmd.go. Hermetic: no network, no OS keychain.

import (
	"bytes"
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
