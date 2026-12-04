package cli

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/keylatch/keylatch/internal/brokerd"
	"github.com/keylatch/keylatch/internal/exitcode"
	"github.com/spf13/cobra"
)

// brokerStep is one step of changing the installed broker: a program by its
// absolute path, which a PATH the caller controls cannot stand in for when the
// step runs as root, or Go code. No step runs a shell.
type brokerStep struct {
	argv     []string
	do       func(ctx context.Context, out io.Writer) error
	what     string
	tolerant bool
}

func argvStep(argv ...string) brokerStep { return brokerStep{argv: argv} }

// describe is the step as a person reads it.
func (s brokerStep) describe() string {
	if s.do != nil {
		return s.what
	}
	quoted := make([]string, len(s.argv))
	for i, a := range s.argv {
		quoted[i] = a
		if runtime.GOOS != "windows" && (a == "" || strings.ContainsAny(a, " \t'\"$`&;|<>*?()[]{}!#~\\")) {
			quoted[i] = "'" + strings.ReplaceAll(a, "'", `'\''`) + "'"
		}
	}
	return strings.Join(quoted, " ")
}

// macSteps are steps of the macOS broker, which run through the host's runner.
func macSteps(in []brokerd.MacStep) []brokerStep {
	out := make([]brokerStep, len(in))
	for i, m := range in {
		out[i] = brokerStep{argv: m.Argv, what: m.Describe(), tolerant: m.Tolerant}
		if m.Do != nil {
			out[i].do = func(ctx context.Context, w io.Writer) error { return m.Run(ctx, brokerd.ExecRunner{}, w) }
		}
	}
	return out
}

// windowsTool is a program of the system's own directory, by its path.
func windowsTool(elems ...string) string {
	root := os.Getenv("SystemRoot")
	if root == "" {
		root = `C:\Windows`
	}
	return filepath.Join(append([]string{root, "System32"}, elems...)...)
}

// brokerRestartCommands restart the installed broker so it runs the binary
// this CLI shipped with.
func brokerRestartCommands() ([]brokerStep, error) {
	switch runtime.GOOS {
	case "linux":
		// The sandbox helper runs the keylatch binary too: an upgrade restarts it,
		// when it is running, beside the daemon.
		return []brokerStep{
			argvStep("/usr/bin/systemctl", "restart", "keylatchd.service"),
			argvStep("/usr/bin/systemctl", "try-restart", "keylatch-sandbox.service"),
		}, nil
	case "darwin":
		return macSteps([]brokerd.MacStep{
			{Argv: []string{"/bin/launchctl", "kickstart", "-k", "system/" + brokerd.MacBrokerLabel}},
			{What: "restart the sandbox helper if it is running", Do: brokerd.RestartMacSandboxHelper},
		}), nil
	case "windows":
		return []brokerStep{argvStep(windowsTool("WindowsPowerShell", "v1.0", "powershell.exe"), "-NoProfile", "-Command", "Restart-Service keylatch")}, nil
	}
	return nil, NewUsageError("the system broker runs on Linux, macOS and Windows only")
}

// brokerRemoveCommands stop and remove the broker's service. The state the
// broker keeps (its keys, secrets and audit log) is left in place.
func brokerRemoveCommands() ([]brokerStep, error) {
	switch runtime.GOOS {
	case "linux":
		return []brokerStep{
			argvStep("/usr/bin/systemctl", "disable", "--now", "keylatchd.socket", "keylatchd.service", "keylatch-sandbox.socket", "keylatch-sandbox.service"),
			argvStep("/usr/bin/systemctl", "daemon-reload"),
		}, nil
	case "darwin":
		return macSteps(brokerd.MacUninstallSteps()), nil
	case "windows":
		sc := windowsTool("sc.exe")
		return []brokerStep{
			argvStep(sc, "stop", brokerd.WindowsServiceName),
			argvStep(sc, "delete", brokerd.WindowsServiceName),
			argvStep(sc, "delete", brokerd.WindowsPromptServiceName),
			argvStep(sc, "delete", brokerd.WindowsSandboxServiceName),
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

// stepLines are what a person runs in place of the steps: each program, quoted
// to paste, or, when a step is Go code, the command that does them all.
func stepLines(c *cobra.Command, steps []brokerStep) []string {
	var lines []string
	for _, s := range steps {
		if s.do != nil {
			who, _ := privilegeWords()
			if who == "root" {
				return []string{"sudo " + c.CommandPath()}
			}
			return []string{c.CommandPath()}
		}
		lines = append(lines, s.describe())
	}
	return lines
}

// runPrivileged runs the steps when this process has the privilege to, and
// prints them for the person to run as root or administrator otherwise.
func runPrivileged(c *cobra.Command, steps []brokerStep) error {
	if !canRunPrivileged() {
		who, how := privilegeWords()
		fmt.Fprintf(c.OutOrStdout(), "this needs %s; run these %s:\n", who, how)
		for _, line := range stepLines(c, steps) {
			fmt.Fprintf(c.OutOrStdout(), "  %s\n", line)
		}
		return NewSecurityBlock("broker: not running as %s", who)
	}
	for _, s := range steps {
		fmt.Fprintf(c.OutOrStdout(), "+ %s\n", s.describe())
		var err error
		if s.do != nil {
			err = s.do(c.Context(), c.OutOrStdout())
		} else {
			var out []byte
			out, err = exec.CommandContext(c.Context(), s.argv[0], s.argv[1:]...).CombinedOutput() //nolint:gosec // G204: fixed programs by absolute path built above
			if err != nil {
				err = fmt.Errorf("%w: %s", err, strings.TrimSpace(string(out)))
			}
		}
		if err != nil && !s.tolerant {
			return withExitCode(exitcode.OperationFailed, fmt.Errorf("%s: %w", s.describe(), err))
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
					for _, line := range stepLines(c, remove) {
						fmt.Fprintf(c.OutOrStdout(), "  %s\n", line)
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
