package cli

import "github.com/spf13/cobra"

// newTokenCmd returns the `token` command group. It has no subcommands: the
// former hidden `token broker` stubs duplicated `keylatch broker` and were
// removed. Gateway tokens live under `keylatch gateway token`.
func newTokenCmd() *cobra.Command {
	return &cobra.Command{
		Use:    "token",
		Short:  "Reserved; use 'keylatch gateway token' to manage gateway tokens",
		Hidden: true,
	}
}
