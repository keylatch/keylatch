package cli

import (
	"strings"

	"github.com/spf13/cobra"
)

// rejectUnknownSubcommands makes every group command (one with subcommands and
// no handler of its own) fail on an argument it does not know. Cobra prints the
// group's help and exits 0 there, so a script calling a command that no longer
// exists (the old policy init, say) would carry on as if it had worked.
func rejectUnknownSubcommands(c *cobra.Command) {
	for _, sub := range c.Commands() {
		rejectUnknownSubcommands(sub)
	}
	if c.Parent() == nil || !c.HasSubCommands() || c.Run != nil || c.RunE != nil {
		return
	}
	c.Args = cobra.ArbitraryArgs
	c.RunE = func(cmd *cobra.Command, args []string) error {
		if len(args) == 0 {
			return cmd.Help()
		}
		msg := "unknown command %q for %q"
		if s := cmd.SuggestionsFor(args[0]); len(s) > 0 {
			return NewUsageError(msg+"; did you mean %s?", args[0], cmd.CommandPath(), strings.Join(s, ", "))
		}
		return NewUsageError(msg+"; run '%s --help' for its commands", args[0], cmd.CommandPath(), cmd.CommandPath())
	}
}
