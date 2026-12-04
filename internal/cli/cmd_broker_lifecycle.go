package cli

import (
	"fmt"
	"os/exec"
	"runtime"
	"strings"

	"github.com/keylatch/keylatch/internal/brokerd"
	"github.com/keylatch/keylatch/internal/exitcode"
	"github.com/spf13/cobra"
)

// brokerRestartCommands restart the installed broker so it runs the binary
// this CLI shipped with.
func brokerRestartCommands() ([][]string, error) {
	switch runtime.GOOS {
	case "linux":
		// The sandbox helper runs the keylatch binary too: an upgrade restarts it,
		// when it is running, beside the daemon.
		return [][]string{{"systemctl", "restart", "keylatchd.service"}, {"systemctl", "try-restart", "keylatch-sandbox.service"}}, nil
	case "darwin":
		// The sandbox helper runs the keylatch binary too, but only while the broker
		// uses it: launchd starts it from the new binary on the next connection, so
		// it is restarted only when it is running, and a restart ends its runs.
		label := "system/" + brokerd.MacSandboxLabel
		helper := `if launchctl print ` + label + ` 2>/dev/null | grep -q 'state = running'; then ` +
			`echo 'restarting the sandbox helper: contained runs under way end'; launchctl kickstart -k ` + label + `; ` +
			`else echo 'the sandbox helper is not running; its next start uses the new binary'; fi`
		return [][]string{
			{"launchctl", "kickstart", "-k", "system/" + brokerd.MacBrokerLabel},
			{"sh", "-c", helper},
		}, nil
	case "windows":
		return [][]string{{"powershell.exe", "-NoProfile", "-Command", "Restart-Service keylatch"}}, nil
	}
	return nil, NewUsageError("the system broker runs on Linux, macOS and Windows only")
}

// brokerRemoveCommands stop and remove the broker's service. The state the
// broker keeps (its keys, secrets and audit log) is left in place.
func brokerRemoveCommands() ([][]string, error) {
	switch runtime.GOOS {
	case "linux":
		return [][]string{
			{"systemctl", "disable", "--now", "keylatchd.socket", "keylatchd.service", "keylatch-sandbox.socket", "keylatch-sandbox.service"},
			{"systemctl", "daemon-reload"},
		}, nil
	case "darwin":
		var out [][]string
		for _, line := range brokerd.MacUninstallCommands() {
			if strings.ContainsAny(line, "$;&|") {
				out = append(out, []string{"sh", "-c", line})
				continue
			}
			out = append(out, strings.Fields(line))
		}
		return out, nil
	case "windows":
		return [][]string{
			{"sc.exe", "stop", brokerd.WindowsServiceName},
			{"sc.exe", "delete", brokerd.WindowsServiceName},
			{"sc.exe", "delete", brokerd.WindowsPromptServiceName},
			{"sc.exe", "delete", brokerd.WindowsSandboxServiceName},
		}, nil
	}
	return nil, NewUsageError("the system broker runs on Linux, macOS and Windows only")
}

// processElevated reports whether this process is root, or an elevated
// administrator on Windows; tests replace it.
var processElevated = elevated

// canRunPrivileged reports whether this process may change system services.
func canRunPrivileged() bool { return processElevated() }

// privilegeWords names who runs the steps and how the steps are offered.
func privilegeWords() (who, how string) {
	if runtime.GOOS == "windows" {
		return "an administrator", "from an elevated prompt"
	}
	return "root", "as root, or re-run with sudo"
}

// runPrivileged runs the commands when this process has the privilege to, and
// prints them for the person to run as root or administrator otherwise.
func runPrivileged(c *cobra.Command, cmds [][]string) error {
	if !canRunPrivileged() {
		who, how := privilegeWords()
		fmt.Fprintf(c.OutOrStdout(), "this needs %s; run these %s:\n", who, how)
		for _, cmd := range cmds {
			fmt.Fprintf(c.OutOrStdout(), "  %s\n", strings.Join(cmd, " "))
		}
		return NewSecurityBlock("broker: not running as %s", who)
	}
	for _, cmd := range cmds {
		fmt.Fprintf(c.OutOrStdout(), "+ %s\n", strings.Join(cmd, " "))
		if out, err := exec.CommandContext(c.Context(), cmd[0], cmd[1:]...).CombinedOutput(); err != nil { //nolint:gosec // G204: fixed commands built above
			return withExitCode(exitcode.OperationFailed, fmt.Errorf("%s: %w: %s", cmd[0], err, strings.TrimSpace(string(out))))
		}
	}
	return nil
}

// newBrokerUpgradeCmd brings the installed broker to this CLI's version.
func newBrokerUpgradeCmd() *cobra.Command {
	install := newBrokerInstallCmd()
	return &cobra.Command{
		Use:   "upgrade",
		Short: "Bring the installed broker to this CLI's version",
		Long: `Rewrite the broker's service files from this CLI, keep its device root and
state, and restart it so it runs the new version. Run it together with every CLI
upgrade: a new CLI that talks to an older broker sends requests the broker does
not know. Needs root or an administrator.`,
		Example: `  sudo keylatch broker upgrade`,
		Args:    cobra.NoArgs,
		RunE: func(c *cobra.Command, _ []string) error {
			if err := delegate(c, install, nil); err != nil {
				return err
			}
			restart, err := brokerRestartCommands()
			if err != nil {
				return err
			}
			return runPrivileged(c, restart)
		},
	}
}

// newBrokerUninstallCmd stops and removes the broker's service.
func newBrokerUninstallCmd() *cobra.Command {
	export := newBrokerExportToUserCmd()
	cmd := &cobra.Command{
		Use:   "uninstall",
		Short: "Stop and remove the system broker",
		Long: `Stop the broker and remove its service. The broker's own state (its keys,
secrets and audit log) stays on disk; remove it by hand when you no longer need
it. With --export, first copy every secret the broker holds for you back into an
in-user install (needs your presence), so Keylatch keeps working without it.`,
		Example: `  keylatch broker uninstall --export
  sudo keylatch broker uninstall`,
		Args: cobra.NoArgs,
		RunE: func(c *cobra.Command, _ []string) error {
			remove, err := brokerRemoveCommands()
			if err != nil {
				return err
			}
			doExport, _ := c.Flags().GetBool("export")
			if doExport {
				if err := delegate(c, export, nil); err != nil {
					return err
				}
				if !canRunPrivileged() {
					// The export ran as this user; removing the service is the
					// part that needs root, so it is left to the person.
					fmt.Fprintln(c.OutOrStdout(), "the secrets are copied into your in-user install; the broker is still installed.")
					who, _ := privilegeWords()
					fmt.Fprintf(c.OutOrStdout(), "to remove its service, run these as %s:\n", who)
					for _, cmd := range remove {
						fmt.Fprintf(c.OutOrStdout(), "  %s\n", strings.Join(cmd, " "))
					}
					return nil
				}
			}
			return runPrivileged(c, remove)
		},
	}
	cmd.Flags().Bool("export", false, "first copy the broker's secrets back into an in-user install")
	return cmd
}
