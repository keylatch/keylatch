package cli

import (
	"github.com/spf13/cobra"

	"github.com/keylatch/keylatch/internal/exitcode"
	"github.com/keylatch/keylatch/internal/onboarding"
	"github.com/keylatch/keylatch/internal/vmtunnel"
)

// newDoctorVMCmd checks one VM set up by `setup vm`: the same checks as the
// setup, stopping at the first that fails, and changing nothing.
func newDoctorVMCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "vm <name>",
		Short: "Check that a VM set up with setup vm still works",
		Long: `Run the checks of setup vm for one VM and stop at the first that fails, with one
thing to run next: Keylatch is running here, GitHub is connected, this computer
reaches the VM, the connection is up, the VM reaches Keylatch, its token and
certificate are accepted, and git ls-remote works for each repository. Nothing
is changed and nothing is asked.`,
		Example: `  keylatch doctor vm devbox`,
		Args:    cobra.ExactArgs(1),
		RunE: func(c *cobra.Command, args []string) error {
			dest, err := vmtunnel.ParseDest(args[0])
			if err != nil {
				return withExitCode(exitcode.UserError, onboarding.ErrVMDestination.With(err))
			}
			v, err := newVMSetup(c, dest, true)
			if err != nil {
				return err
			}
			return v.run(c.Context())
		},
	}
}
