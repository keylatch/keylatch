package cli

import "github.com/spf13/cobra"

// Register attaches the command tree to root: eleven commands and help, plus the
// hidden plumbing that harness configurations, git, Docker and container health
// checks call. Nothing else is registered, and no old name is kept as an alias.
func Register(root *cobra.Command) {
	root.AddGroup(&cobra.Group{ID: "start", Title: "Getting Started"})
	root.AddGroup(&cobra.Group{ID: "daily", Title: "Daily Use"})
	root.AddGroup(&cobra.Group{ID: "operate", Title: "Operate"})

	addCmd(root, newSetupTreeCmd(), "start")
	addCmd(root, newConnectionCmd(), "start")
	addCmd(root, newRunTreeCmd(), "daily")
	addCmd(root, newPolicyTreeCmd(), "daily")
	addCmd(root, newGatewayTreeCmd(), "operate")
	addCmd(root, newBrokerTreeCmd(), "operate")
	addCmd(root, newAuditTreeCmd(), "operate")
	addCmd(root, newDoctorCmdImpl(), "operate")
	addCmd(root, newConfigTreeCmd(), "operate")
	addCmd(root, newUICmd(), "operate")
	addCmd(root, newEgressCmd(), "operate")

	root.SetHelpCommand(newHelpCmd())
	root.SetHelpCommandGroupID("operate")
	root.CompletionOptions.DisableDefaultCmd = true

	for _, hidden := range hiddenCommands() {
		hidden.Hidden = true
		root.AddCommand(hidden)
	}
	registerExperimentalFeatures(root)
	applyHelpText(root)
	rejectUnknownSubcommands(root)
}

// hiddenCommands are callable plumbing, not part of the visible tree.
func hiddenCommands() []*cobra.Command {
	guard := newGuardCmd()
	guard.AddCommand(newScanCmd())
	return []*cobra.Command{guard, newGitCredentialCmd(), newDockerCredentialCmd(), newHealthCmd(), newMCPCmd()}
}
