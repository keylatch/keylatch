package cli

import (
	"bytes"
	"testing"

	"github.com/spf13/cobra"
)

// Every group command refuses a subcommand it does not have, so a script that
// calls a removed command fails instead of getting the help text and exit 0.
func TestGroupCommandsRejectUnknownSubcommands(t *testing.T) {
	var groups []string
	var walk func(c *cobra.Command)
	walk = func(c *cobra.Command) {
		for _, sub := range c.Commands() {
			if sub.HasSubCommands() {
				groups = append(groups, sub.CommandPath())
			}
			walk(sub)
		}
	}
	walk(NewRootCommand())
	if len(groups) == 0 {
		t.Fatal("no group commands found")
	}
	for _, path := range groups {
		root := NewRootCommand()
		var out bytes.Buffer
		root.SetOut(&out)
		root.SetErr(&out)
		args := append(splitPath(path), "no-such-command")
		root.SetArgs(args)
		err := root.Execute()
		if err == nil {
			t.Errorf("%s no-such-command: want an error, got exit 0", path)
		}
	}
}

func splitPath(p string) []string {
	var parts []string
	for i, w := range bytes.Fields([]byte(p)) {
		if i > 0 { // drop the binary name
			parts = append(parts, string(w))
		}
	}
	return parts
}
