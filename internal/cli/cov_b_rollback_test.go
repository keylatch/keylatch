package cli

// Coverage for rollback_cmd.go flag and argument validation.
// Hermetic: no network, no OS keychain.

import (
	"bytes"
	"testing"
)

func TestRollbackCmd_RequiresTwoArgs(t *testing.T) {
	root := NewRootCommand()
	root.SetOut(bytes.NewBuffer(nil))
	root.SetErr(bytes.NewBuffer(nil))
	root.SetArgs([]string{"connection", "rollback", "only-one-arg"})

	err := root.Execute()
	if err == nil {
		t.Fatal("expected error when version argument is missing")
	}
}
