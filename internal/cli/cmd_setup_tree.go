package cli

import (
	"fmt"
	"os"
	"path/filepath"

	"github.com/keylatch/keylatch/internal/completion"
	"github.com/keylatch/keylatch/internal/harness"
	"github.com/keylatch/keylatch/internal/llmcontext"
	"github.com/keylatch/keylatch/internal/paths"
	"github.com/spf13/cobra"
)

// newSetupTreeCmd returns `setup`: the guided first run, and the steps it is
// made of, each of which can be run alone.
func newSetupTreeCmd() *cobra.Command {
	cmd := newSetupCmd()
	cmd.AddCommand(newSetupVaultCmd(), newSetupAgentCmd(), newSetupBrokerCmd(), newSetupCICmd())
	cmd.Flags().String("broker", setupBrokerAuto, "install the system broker: auto (ask; without a prompt, print the command), yes or no")
	cmd.PreRunE = func(c *cobra.Command, _ []string) error {
		switch v, _ := c.Flags().GetString("broker"); v {
		case setupBrokerAuto, setupBrokerYes, setupBrokerNo:
			return nil
		default:
			return NewUsageError("setup: --broker takes auto, yes or no, not %q", v)
		}
	}
	run := cmd.RunE
	cmd.RunE = func(c *cobra.Command, args []string) error {
		if err := run(c, args); err != nil {
			return err
		}
		if interactiveSetup(c) {
			installShellCompletion(c)
		}
		return nil
	}
	cmd.Example = `  keylatch setup
  keylatch setup vault bitwarden
  keylatch setup agent claude-code
  keylatch setup broker
  keylatch setup ci --provider github-actions`
	return cmd
}

func newSetupAgentCmd() *cobra.Command {
	install, uninstall, preset := newAgentInstallCmd(), newAgentUninstallCmd(), newAgentSetupCmd()
	cmd := &cobra.Command{
		Use:   "agent <name>",
		Short: "Wire an agent harness to Keylatch",
		Long: `Wire an agent harness to Keylatch: the pre-tool guard hook, the MCP server and
the rules block that tells the agent to use 'keylatch run' and never to ask for
keys. Every file is saved as <name>.keylatch.bak before it changes; --dry-run
prints the diff and writes nothing.

After the install it offers to start the harness through 'keylatch run --agent',
so typing its name (for example claude) always starts a registered agent
session: a shell alias for bash, zsh, fish or the PowerShell profile, or a
wrapper script on PATH. You see the diff first and can decline. The harness's
absolute path is recorded, so the wrapper never finds itself.

--remove undoes all of it: the files the install wrote, the alias or wrapper
and the recorded path.

` + harnessTable(),
		Example: `  keylatch setup agent claude-code --dry-run
  keylatch setup agent claude-code
  keylatch setup agent claude-code --remove
  keylatch setup agent --all`,
		Args: cobra.MaximumNArgs(1),
	}
	allFlagsFrom(cmd, install)
	allFlagsFrom(cmd, preset)
	cmd.Flags().Bool("remove", false, "remove what setup agent wrote for this harness")
	cmd.RunE = func(c *cobra.Command, args []string) error {
		remove, _ := c.Flags().GetBool("remove")
		dry, _ := c.Flags().GetBool("dry-run")
		all, _ := c.Flags().GetBool("all")
		if all || len(args) == 0 {
			if remove {
				return delegate(c, uninstall, args)
			}
			return delegate(c, install, args)
		}
		if d, ok := harness.Resolve(args[0]); ok {
			if remove {
				if err := removeAgentLauncher(c, d, dry); err != nil {
					return err
				}
				return delegate(c, uninstall, []string{d.ID})
			}
			diff, _ := c.Flags().GetBool("diff")
			if diff {
				_ = install.Flags().Set("dry-run", "true")
			}
			if err := delegate(c, install, []string{d.ID}); err != nil {
				return err
			}
			return offerAgentLauncher(c, d, dry || diff)
		}
		if remove {
			return NewUsageError("--remove works on a coding agent harness (one of %s)", joinIDs(installableIDs()))
		}
		return delegate(c, preset, args)
	}
	return cmd
}

func joinIDs(ids []string) string {
	out := ""
	for i, id := range ids {
		if i > 0 {
			out += ", "
		}
		out += id
	}
	return out
}

func newSetupBrokerCmd() *cobra.Command {
	install, presence := newBrokerInstallCmd(), newBrokerEnrollPresenceCmd()
	cmd := &cobra.Command{
		Use:   "broker",
		Short: "Install the system broker and enrol presence",
		Long: `Install the system broker (needs root or an administrator): on Linux the
keylatch system user and the systemd units, on macOS the LaunchDaemon and the
presence right, on Windows the keylatch service. Then enrol presence where the
platform supports it (a Windows Hello gesture); on other platforms that step
does not apply and is skipped. Run it once, then 'keylatch broker adopt' moves
your secrets into the broker.`,
		Example: `  sudo keylatch setup broker
  keylatch broker adopt`,
		Args: cobra.NoArgs,
		RunE: func(c *cobra.Command, args []string) error {
			if err := delegate(c, install, nil); err != nil {
				return err
			}
			if c.Flags().Changed("key-file") || c.Flags().Changed("user") {
				return delegate(c, presence, nil)
			}
			fmt.Fprintln(c.OutOrStdout(), "presence: run 'keylatch setup broker --user <name> --key-file <file>' on Windows to enrol a Hello key")
			return nil
		},
	}
	flagsFrom(cmd, presence, "key-file", "user")
	return cmd
}

func newSetupCICmd() *cobra.Command {
	write, exchange := newInitCICmd(), newCIExchangeCmd()
	cmd := &cobra.Command{
		Use:   "ci",
		Short: "Write the CI configuration, or exchange the job identity inside a CI job",
		Long: `Without exchange flags, write a keylatch.yaml skeleton and print a GitHub
Actions workflow (with --write, save it to .github/workflows/keylatch-ci.yml).
Safe to re-run; an existing keylatch.yaml is kept unless --force is given.

Inside a CI job, or with --provider, --audience, --env-file or --token-env, verify
the job's OIDC token against the ci.trust entries in the operator's config and
scope the later keylatch commands in the job to the trusted connections. The
token is never printed.`,
		Example: `  keylatch setup ci --write
  keylatch setup ci --provider github-actions --audience keylatch`,
		Args: cobra.NoArgs,
	}
	allFlagsFrom(cmd, write)
	allFlagsFrom(cmd, exchange)
	cmd.RunE = func(c *cobra.Command, args []string) error {
		exchanging := os.Getenv("GITHUB_ACTIONS") == "true" || os.Getenv("GITLAB_CI") == "true"
		for _, f := range []string{"provider", "audience", "env-file", "token-env"} {
			if c.Flags().Changed(f) {
				exchanging = true
			}
		}
		if c.Flags().Changed("write") || c.Flags().Changed("config") {
			exchanging = false
		}
		if exchanging {
			if p, _ := c.Flags().GetString("provider"); p == "" {
				return NewUsageError("setup ci: exchanging the job identity needs --provider github-actions or gitlab")
			}
			return delegate(c, exchange, nil)
		}
		return delegate(c, write, nil)
	}
	return cmd
}

// installShellCompletion writes the completion script for the person's shell
// into Keylatch's configuration directory and says how to load it. It is part
// of setup, so there is no command of its own; a failure is reported and does
// not fail setup.
func installShellCompletion(c *cobra.Command) {
	dir := filepath.Join(paths.ConfigDir(llmcontext.DefaultLookup), "completions")
	t, err := completion.Install(completion.ShellFromPath(os.Getenv("SHELL")), c.Root(), dir)
	if err != nil {
		fmt.Fprintf(c.ErrOrStderr(), "setup: shell completion not written: %v\n", err)
		return
	}
	fmt.Fprintf(c.ErrOrStderr(), "shell completion written to %s\n  %s\n", t.Path, t.Hint)
}

// interactiveSetup reports a guided setup run by a person: the headless and
// non-interactive forms print machine-readable output, which a completion
// notice would break.
func interactiveSetup(c *cobra.Command) bool {
	for _, f := range []string{"headless", "non-interactive", "from-env"} {
		if v, _ := c.Flags().GetBool(f); v {
			return false
		}
	}
	if fields, _ := c.Flags().GetStringArray("stdin-field"); len(fields) > 0 {
		return false
	}
	return true
}
