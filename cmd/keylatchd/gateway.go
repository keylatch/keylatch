package main

import (
	"github.com/keylatch/keylatch/internal/cli"
	"github.com/spf13/cobra"
)

// newGatewayCmd runs the keylatch gateway commands from this binary, since the desktop app bundles only keylatchd and starts the gateway by re-running it.
func newGatewayCmd() *cobra.Command {
	return &cobra.Command{
		Use:                "gateway",
		Short:              "Run the keylatch gateway commands (same as `keylatch gateway`)",
		Hidden:             true,
		DisableFlagParsing: true,
		RunE: func(cmd *cobra.Command, args []string) error {
			root := cli.NewRootCommand()
			root.SetArgs(append([]string{"gateway"}, args...))
			root.SetOut(cmd.OutOrStdout())
			root.SetErr(cmd.ErrOrStderr())
			return root.ExecuteContext(cmd.Context())
		},
	}
}
