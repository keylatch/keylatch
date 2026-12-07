package cli_test

import (
	"bytes"
	"context"
	"testing"

	"github.com/keylatch/keylatch/internal/cli"
)

// runModesCmd executes `keylatch help modes [args...]` via the real root command
// and returns stdout as a string.
func runModesCmd(t *testing.T, args ...string) string {
	t.Helper()
	root := cli.NewRootCommand()
	var buf bytes.Buffer
	root.SetOut(&buf)
	root.SetErr(&buf)
	root.SetArgs(append([]string{"modes"}, args...))
	if err := root.ExecuteContext(context.Background()); err != nil {
		t.Logf("ExecuteContext error: %v", err)
	}
	return buf.String()
}
