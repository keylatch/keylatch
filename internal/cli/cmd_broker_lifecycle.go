package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/keylatch/keylatch/internal/brokerapi"
	"github.com/keylatch/keylatch/internal/brokerd"
	"github.com/keylatch/keylatch/internal/exitcode"
	"github.com/keylatch/keylatch/internal/llmcontext"
	"github.com/keylatch/keylatch/internal/onboardsys"
	"github.com/keylatch/keylatch/internal/version"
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
	return filepath.Join(append([]string{onboardsys.SystemDirectory()}, elems...)...)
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
		// The helpers are services the broker starts on demand and that run the
		// keylatch binary too: one that is running is stopped, and starts again
		// from the new binary at the next request. One that is not running
		// fails to stop, which is no matter.
		sc := windowsTool("sc.exe")
		return []brokerStep{
			argvStep(windowsTool("WindowsPowerShell", "v1.0", "powershell.exe"), "-NoProfile", "-Command", "Restart-Service keylatch"),
			{argv: []string{sc, "stop", brokerd.WindowsSandboxServiceName}, tolerant: true},
			{argv: []string{sc, "stop", brokerd.WindowsPromptServiceName}, tolerant: true},
		}, nil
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

// brokerHost is the installed broker as the install family sees it.
type brokerHost interface {
	Leftovers(ctx context.Context) ([]brokerd.Leftover, error)
	Purge(ctx context.Context) (brokerd.PurgeResult, error)
	// Installed reports whether the broker's service is set up, asking only the
	// service manager and the service files.
	Installed(ctx context.Context) (bool, error)
	// DaemonPath is the program the installed service runs.
	DaemonPath(ctx context.Context) (string, error)
}

// systemBroker is this OS's installer, which reports what of the broker is on the
// host and removes it; tests replace it.
var systemBroker = func(out io.Writer) (brokerHost, error) {
	switch runtime.GOOS {
	case "linux":
		return &brokerd.Installer{Root: "/", Run: brokerd.ExecRunner{}, Euid: brokerEuid, Out: out}, nil
	case "darwin":
		return &brokerd.MacInstaller{Root: "/", Run: brokerd.ExecRunner{}, Euid: brokerEuid, Out: out}, nil
	case "windows":
		return &brokerd.WindowsInstaller{Host: windowsHost(), Run: brokerd.ExecRunner{}, Out: out, Native: brokerd.NewWindowsNative()}, nil
	}
	return nil, NewUsageError("the system broker runs on Linux, macOS and Windows only")
}

// brokerOnHost reports whether a broker service or its definition is on this
// host, by its service and property list, not by whether its socket answers: an
// upgrade is for a broker that is down or does not match this CLI. It asks
// nothing else, so a failing account or registry tool cannot stop an upgrade.
func brokerOnHost(ctx context.Context) (bool, error) {
	host, err := systemBroker(io.Discard)
	if err != nil {
		return false, err
	}
	return host.Installed(ctx)
}

// How long an upgrade waits for the restarted broker to answer, how often it
// asks, and how long one question or one run of the installed program may take.
var (
	upgradeWait         = 30 * time.Second
	upgradePoll         = 500 * time.Millisecond
	upgradeProbeTimeout = 10 * time.Second
)

// upgradeNow and upgradeSleep are the clock the wait for the restarted broker
// runs on; tests replace them so the wait does not depend on how fast the
// machine's timers fire.
var (
	upgradeNow   = time.Now
	upgradeSleep = func(ctx context.Context, d time.Duration) error {
		t := time.NewTimer(d)
		defer t.Stop()
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-t.C:
			return nil
		}
	}
)

// errProbeAsRoot means the broker could not be asked from this root shell.
var errProbeAsRoot = errors.New("the broker does not serve root")

// brokerProbe asks the broker for its status. The broker serves ordinary
// accounts only and refuses root, so under sudo the question is asked by the
// account that ran sudo.
var brokerProbe = func(ctx context.Context) (brokerDaemonStatus, error) {
	if os.Geteuid() != 0 {
		answer := make(chan brokerDaemonStatus, 1)
		go func() { answer <- brokerDaemonState(llmcontext.DefaultLookup) }()
		select {
		case st := <-answer:
			return st, nil
		case <-ctx.Done():
			return brokerDaemonStatus{}, ctx.Err()
		}
	}
	uid := os.Getenv("SUDO_UID")
	if _, err := strconv.ParseUint(uid, 10, 32); err != nil || uid == "0" {
		return brokerDaemonStatus{}, errProbeAsRoot
	}
	sudo, self := onboardsys.SystemSudo(), ""
	if sudo != "" {
		self, _ = os.Executable()
	}
	if sudo == "" || self == "" {
		return brokerDaemonStatus{}, errProbeAsRoot
	}
	out, err := exec.CommandContext(ctx, sudo, "-n", "-u", "#"+uid, "--", self, "broker", "status", "--json").Output() //nolint:gosec // G204: the system's sudo and this program, with a numeric id
	if err != nil {
		return brokerDaemonStatus{}, fmt.Errorf("ask the broker as uid %s: %w", uid, err)
	}
	var st brokerStatusOutput
	if err := json.Unmarshal(out, &st); err != nil {
		return brokerDaemonStatus{}, fmt.Errorf("read the broker's status: %w", err)
	}
	return st.Daemon, nil
}

// runVersion runs an installed program with --version; tests replace it.
var runVersion = func(ctx context.Context, program string) (string, error) {
	out, err := exec.CommandContext(ctx, program, "--version").CombinedOutput() //nolint:gosec // G204: the program the root-owned service definition names
	return string(out), err
}

// checkInstalledProgram asks the program the broker's service actually runs, found
// in its unit, property list or service entry and not next to this CLI, for its
// version, with no socket involved. A program of another version is the old one
// still installed: the restart brought the service back on it.
func checkInstalledProgram(ctx context.Context, host brokerHost, w io.Writer) error {
	want := version.Version
	program, err := host.DaemonPath(ctx)
	if err != nil {
		return withExitCode(exitcode.OperationFailed, fmt.Errorf("the program the broker's service runs could not be found: %w", err))
	}
	rctx, cancel := context.WithTimeout(ctx, upgradeProbeTimeout)
	defer cancel()
	out, err := runVersion(rctx, program)
	got := strings.TrimSpace(out)
	if err != nil {
		return withExitCode(exitcode.OperationFailed, fmt.Errorf("%s, which the broker's service runs, did not report its version (%v): install the matching package, then run 'broker upgrade' again", program, err))
	}
	if brokerapi.IsDev(want) {
		fmt.Fprintf(w, "%s reports %q; this CLI is a development build, so the versions are not compared\n", program, got)
		return nil
	}
	for _, f := range strings.FieldsFunc(got, func(r rune) bool { return r == ' ' || r == '(' || r == ')' || r == ',' }) {
		if strings.TrimPrefix(f, "v") == want {
			fmt.Fprintf(w, "%s, which the broker's service runs, is %s, which matches this CLI\n", program, want)
			return nil
		}
	}
	return withExitCode(exitcode.OperationFailed, fmt.Errorf("%s, which the broker's service runs, reports %q but this CLI is %s: install the matching package, then run 'broker upgrade' again", program, got, want))
}

// waitBrokerVersion waits for the restarted broker to answer and checks that it
// reports this CLI's version. A skew reply is the answer: the broker is another
// version, so it does not wait for a better one.
func waitBrokerVersion(ctx context.Context, w io.Writer) error {
	want := version.Version
	deadline := upgradeNow().Add(upgradeWait)
	var last string
	for {
		pctx, cancel := context.WithTimeout(ctx, upgradeProbeTimeout)
		st, err := brokerProbe(pctx)
		cancel()
		switch {
		case errors.Is(err, errProbeAsRoot):
			fmt.Fprintf(w, "the broker was not asked over its socket: it refuses root and sudo did not say who you are. Run 'keylatch broker status' as your own account and check that it reports %s\n", want)
			return nil
		case err != nil:
			last = err.Error()
		case st.Skew:
			return withExitCode(exitcode.OperationFailed, fmt.Errorf("the broker does not match this CLI after the restart: %s", st.Error))
		case st.Reachable && (brokerapi.IsDev(want) || st.Version == want):
			fmt.Fprintf(w, "the broker answers as %s, which matches this CLI\n", st.Version)
			return nil
		case st.Reachable:
			return withExitCode(exitcode.OperationFailed, fmt.Errorf("the broker answers as %s but this CLI is %s: the installed keylatchd is not this version; install the matching package, then run 'broker upgrade' again", st.Version, want))
		default:
			last = st.Error
		}
		if !upgradeNow().Add(upgradePoll).Before(deadline) {
			if last == "" {
				last = "no answer"
			}
			return withExitCode(exitcode.OperationFailed, fmt.Errorf("the broker did not answer as %s after the restart: %s", want, last))
		}
		if err := upgradeSleep(ctx, upgradePoll); err != nil {
			return err
		}
	}
}

// newBrokerUpgradeCmd brings the installed broker to this CLI's version.
func newBrokerUpgradeCmd() *cobra.Command {
	install := newBrokerInstallCmd()
	return &cobra.Command{
		Use:   "upgrade",
		Short: "Bring the installed broker to this CLI's version",
		Long: `Rewrite the broker's service files from this CLI, keep its device root and
state, restart the broker and the sandbox helper so they run the installed
binaries, and check that the broker answers with this CLI's version. The
programs themselves (keylatchd and keylatch) come from your package or archive:
install the new ones first. On macOS and Windows the upgrade copies the running
keylatch and the keylatchd beside it over the copies setup made in the system
location, so run it from the new install (after brew upgrade, through
"$(brew --prefix)/bin/keylatch"). Linux units enrolled for service credentials
pin the programs they run: after a package upgrade changes one, enroll the unit
again. Run it together with every CLI upgrade: a new CLI
that talks to an older broker sends requests the broker does not know.

The upgrade never goes through the broker's socket, so it works on a broker whose
version this CLI does not match, or that does not answer. The broker applies its
own state migrations when it starts. A broker that is not installed is not
installed by this command: run 'keylatch setup broker'. Needs root or an
administrator.`,
		Example: `  sudo keylatch broker upgrade`,
		Args:    cobra.NoArgs,
		RunE: func(c *cobra.Command, _ []string) error {
			if canRunPrivileged() {
				on, err := brokerOnHost(c.Context())
				if err != nil {
					return withExitCode(exitcode.OperationFailed, fmt.Errorf("broker upgrade: %w", err))
				}
				if !on {
					return NewUsageError("broker upgrade: the system broker is not installed on this machine; run 'sudo keylatch setup broker'")
				}
			}
			if err := delegate(c, install, nil); err != nil {
				return err
			}
			restart, err := brokerRestartCommands()
			if err != nil {
				return err
			}
			if err := runPrivileged(c, restart); err != nil {
				return err
			}
			host, err := systemBroker(io.Discard)
			if err != nil {
				return err
			}
			if err := checkInstalledProgram(c.Context(), host, c.OutOrStdout()); err != nil {
				return err
			}
			return waitBrokerVersion(c.Context(), c.OutOrStdout())
		},
	}
}

// purgeSummary says what --purge removes on this OS, for the question and the help.
func purgeSummary() string {
	switch runtime.GOOS {
	case "darwin":
		return `the broker, presence helper and sandbox helper LaunchDaemons and their property lists and sockets, the programs setup copied into /usr/local/libexec/keylatch and /usr/local/bin, the dev.keylatch.presence right, the _keylatch account and group, the accounts of enrolled services, the state directory /var/db/keylatch (keys, secrets, audit log) and the device root`
	case "windows":
		return `the keylatch, keylatch-prompt and keylatch-sandbox services, the virtual account NT SERVICE\keylatch, the programs setup copied into Program Files\Keylatch, the state directories (keys, secrets, audit log, sealed device root) and the AppContainer profiles of contained runs`
	}
	return `the keylatchd and keylatch-sandbox sockets and services, the polkit policy, the keylatch account and group, /var/lib/keylatch (keys, secrets, audit log), /etc/keylatch (the sealed device root) and the socket directories /run/keylatch and /run/keylatch-sandbox`
}

// runBrokerPurge removes everything the broker put on this machine.
func runBrokerPurge(c *cobra.Command, doExport bool) error {
	if doExport {
		return NewUsageError("broker uninstall: --export needs your own account's presence and --purge needs root: run 'keylatch broker uninstall --export' first, then 'sudo keylatch broker uninstall --purge'")
	}
	host, err := systemBroker(c.OutOrStdout())
	if err != nil {
		return err
	}
	yes, _ := c.Flags().GetBool("yes")
	if yes && setupBrokerHost.llmSession() {
		return NewSecurityBlock("broker uninstall --purge --yes needs you at the keyboard: an AI session is running this command, and only you can approve removing the broker; run it yourself")
	}
	if !canRunPrivileged() {
		who, how := privilegeWords()
		return NewSecurityBlock("broker uninstall --purge needs %s: run it %s", who, how)
	}
	fmt.Fprintf(c.OutOrStdout(), "--purge removes %s.\nThe secrets the broker holds are lost unless you ran 'keylatch broker uninstall --export' or have a 'keylatch config backup'.\n", purgeSummary())
	if !yes && !confirmPrompt(c, "Remove the system broker and all of its data? This cannot be undone. [y/N]: ") {
		return NewUsageError("broker uninstall --purge: not confirmed, nothing was removed (it asks on a terminal and refuses without one; --yes answers for you)")
	}
	res, err := host.Purge(c.Context())
	if err != nil {
		return withExitCode(exitcode.OperationFailed, fmt.Errorf("broker uninstall --purge: %w", err))
	}
	var removed, missing, kept int
	for _, it := range res.Items {
		switch it.Status {
		case brokerd.PurgeRemoved:
			removed++
		case brokerd.PurgeMissing:
			missing++
		case brokerd.PurgeKept:
			kept++
		}
	}
	if kept > 0 {
		fmt.Fprintf(c.OutOrStdout(), "purged: %d removed, %d already gone, %d kept (listed above; they are not the broker's to remove from here); the scan found nothing else of the broker\n", removed, missing, kept)
		return nil
	}
	fmt.Fprintf(c.OutOrStdout(), "purged: %d removed, %d already gone; a scan finds nothing of the broker left\n", removed, missing)
	return nil
}

// newBrokerUninstallCmd stops and removes the broker's service.
func newBrokerUninstallCmd() *cobra.Command {
	export := newBrokerExportToUserCmd()
	cmd := &cobra.Command{
		Use:   "uninstall",
		Short: "Stop and remove the system broker",
		Long: `Stop the broker and remove its service. The broker's own state (its keys,
secrets and audit log), its device root and its system account stay, so a later
'keylatch setup broker' brings the same broker back. On Linux the services are
stopped and disabled and the unit files stay; on macOS the jobs are unloaded and
their property lists, sockets and the presence right are removed; on Windows the
services are deleted. With --export, first copy every secret the broker holds
for you back into an in-user install (needs your presence), so Keylatch keeps
working without it.

With --purge, remove the broker completely instead, with everything it made:
  Linux    the keylatchd and keylatch-sandbox sockets and services, the polkit
           policy, the keylatch account and group, /var/lib/keylatch (keys,
           secrets, audit log), /etc/keylatch (the sealed device root) and the
           socket directories /run/keylatch and /run/keylatch-sandbox
  macOS    the broker, presence helper and sandbox helper LaunchDaemons with
           their property lists and sockets, the dev.keylatch.presence right,
           the _keylatch account and group, the accounts of enrolled services
           and /var/db/keylatch (keys, secrets, audit log, device root)
  Windows  the keylatch, keylatch-prompt and keylatch-sandbox services, the
           virtual account NT SERVICE\keylatch, the state directories (keys,
           secrets, audit log, sealed device root) and the AppContainer
           profiles of contained runs
It asks for confirmation on a terminal and refuses without one; --yes answers
for you, for scripts, and is refused in an AI session. It needs root (an
administrator on Windows), reports each item it removed or found already gone,
and can be run again after a failure to finish the job. It ends with a scan and
fails if anything of the broker is left. The secrets it holds are gone with it:
run --export first, or keep a 'keylatch config backup'.`,
		Example: `  keylatch broker uninstall --export
  sudo keylatch broker uninstall
  sudo keylatch broker uninstall --purge
  sudo keylatch broker uninstall --purge --yes`,
		Args: cobra.NoArgs,
		RunE: func(c *cobra.Command, _ []string) error {
			doExport, _ := c.Flags().GetBool("export")
			if purge, _ := c.Flags().GetBool("purge"); purge {
				return runBrokerPurge(c, doExport)
			}
			remove, err := brokerRemoveCommands()
			if err != nil {
				return err
			}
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
	cmd.Flags().Bool("yes", false, "with --purge, do not ask for confirmation (refused in an AI session)")
	cmd.Flags().Bool("purge", false, "remove the broker completely: its account, state, helpers and socket directories (cannot be undone)")
	return cmd
}
