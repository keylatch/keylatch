package cli

import (
	"fmt"
	"io"
	"os"
	"os/exec"
	"runtime"
	"strings"

	"github.com/spf13/cobra"

	"github.com/keylatch/keylatch/internal/exitcode"
	"github.com/keylatch/keylatch/internal/llmcontext"
)

// The values of `keylatch setup --broker`.
const (
	setupBrokerAuto = "auto"
	setupBrokerYes  = "yes"
	setupBrokerNo   = "no"
)

// setupBrokerPrompt is the question the guided setup asks; Yes is the default.
const setupBrokerPrompt = "Install the system broker? It moves keys out of your account [Y/n] "

// brokerSetupHost is what the guided setup needs to know about this machine to
// install the system broker, and how it runs the install. Tests replace it so
// no probe touches the real system and nothing is installed.
type brokerSetupHost struct {
	goos     string
	elevated func() bool
	systemd  func() bool
	// sudo and powershell return the absolute path of the tool that asks for
	// the privilege, or "" when the system has none. They never search PATH:
	// the program that gains administrator rights must not be one a user
	// directory can shadow.
	sudo       func() string
	powershell func() string
	// trusted reports that only the administrator can change the executable,
	// so running it with more rights hands nobody anything.
	trusted    func(path string) bool
	executable func() (string, error)
	installed  func(llmcontext.Lookup) bool
	// installHere installs in this process, writing to out; it is used when
	// already elevated.
	installHere func(c *cobra.Command, out io.Writer) error
	// run starts a privileged command and waits for it.
	run func(*exec.Cmd) error
}

// setupBrokerExeVar carries the executable path to PowerShell, which reads it
// as data; the path never becomes part of the script text.
const setupBrokerExeVar = "KEYLATCH_SETUP_EXE"

// setupBrokerElevateScript starts this executable elevated, waits for it and
// exits with its exit code, so a failed install is a failed command.
const setupBrokerElevateScript = "$ErrorActionPreference = 'Stop'; " +
	"$p = Start-Process -FilePath $env:" + setupBrokerExeVar + " -ArgumentList 'setup','broker' -Verb RunAs -Wait -PassThru; " +
	"exit $p.ExitCode"

var setupBrokerHost = brokerSetupHost{
	goos:     runtime.GOOS,
	elevated: elevated,
	systemd: func() bool {
		_, err := os.Stat("/run/systemd/system")
		return err == nil
	},
	sudo:       systemSudo,
	powershell: systemPowerShell,
	trusted:    adminOnlyWritable,
	executable: os.Executable,
	installed:  func(lookup llmcontext.Lookup) bool { return brokerInstalled(lookup) },
	installHere: func(c *cobra.Command, out io.Writer) error {
		return delegateTo(c, newSetupBrokerCmd(), nil, out)
	},
	run: (*exec.Cmd).Run,
}

// laterCommand is the command that installs the broker from a prompt that has
// the privilege, for the platform.
func (h brokerSetupHost) laterCommand() string {
	if h.goos == "windows" {
		return "keylatch setup broker   (in an elevated prompt)"
	}
	return "sudo keylatch setup broker"
}

// blocker names what stops setup from installing the broker on this machine,
// or returns "" when it can.
func (h brokerSetupHost) blocker() string {
	if h.goos == "linux" && !h.systemd() {
		return "systemd is not running here"
	}
	if h.elevated() {
		return ""
	}
	if h.goos == "windows" {
		if h.powershell() == "" {
			return "PowerShell is not available to ask for administrator rights"
		}
	} else if h.sudo() == "" {
		return "sudo is not installed"
	}
	if self, err := h.executable(); err != nil || !h.trusted(self) {
		return "keylatch is installed where other users can change it, so setup does not run it with more rights"
	}
	return ""
}

// install runs `keylatch setup broker` with the privilege it needs: in this
// process when already elevated, through sudo on Linux and macOS, through a
// UAC prompt on Windows. Its output goes to out.
func (h brokerSetupHost) install(c *cobra.Command, out io.Writer) error {
	if h.elevated() {
		return h.installHere(c, out)
	}
	self, err := h.executable()
	if err != nil {
		return err
	}
	var cmd *exec.Cmd
	if h.goos == "windows" {
		cmd = exec.CommandContext(c.Context(), h.powershell(), "-NoProfile", "-NonInteractive", "-Command", setupBrokerElevateScript) //nolint:gosec // the tool is a fixed system path and the script holds no input
		cmd.Env = append(os.Environ(), setupBrokerExeVar+"="+self)
	} else {
		cmd = exec.CommandContext(c.Context(), h.sudo(), self, "setup", "broker") //nolint:gosec // the tool is a fixed system path and blocker checked the binary
	}
	cmd.Stdin, cmd.Stdout, cmd.Stderr = c.InOrStdin(), out, c.ErrOrStderr()
	return h.run(cmd)
}

// validateSetupBrokerFlag rejects a --broker value setup does not know and the
// one combination that cannot do what it says: --headless prints only its JSON
// result and installs nothing.
func validateSetupBrokerFlag(c *cobra.Command, _ []string) error {
	mode, _ := c.Flags().GetString("broker")
	switch mode {
	case setupBrokerAuto, setupBrokerNo:
		return nil
	case setupBrokerYes:
		if headless, _ := c.Flags().GetBool("headless"); headless {
			return NewUsageError("setup: --broker=yes cannot be combined with --headless; run 'sudo keylatch setup broker' after it, or use --non-interactive")
		}
		return nil
	}
	return NewUsageError("setup: --broker takes auto, yes or no, not %q", mode)
}

// setupStepBroker offers the system broker at the end of the guided setup. The
// broker is the recommended configuration: it keeps the keys, the policy and
// the audit log out of the account an agent runs in. --broker decides: "yes"
// installs, "no" skips, and "auto" asks a person (default Yes) and, with no one
// to ask, prints the command to run later and continues.
func setupStepBroker(c *cobra.Command, interactive bool) error {
	mode, _ := c.Flags().GetString("broker")
	if mode == setupBrokerNo {
		return nil
	}
	// A scripted run that did not ask about the broker keeps its output.
	if !interactive && mode == setupBrokerAuto && !c.Flags().Changed("broker") {
		return nil
	}
	h := setupBrokerHost
	out := c.OutOrStdout()
	if !interactive {
		out = c.ErrOrStderr()
	}
	switch h.goos {
	case "linux", "darwin", "windows":
	default:
		return nil
	}
	if h.installed(llmcontext.DefaultLookup) {
		fmt.Fprintln(out, "The system broker is installed.")
		return nil
	}
	if reason := h.blocker(); reason != "" {
		if mode == setupBrokerYes {
			return withExitCode(exitcode.OperationFailed, fmt.Errorf("setup: the system broker cannot be installed from here: %s; run later: %s", reason, h.laterCommand()))
		}
		printBrokerLater(out, h, reason)
		return nil
	}
	if mode == setupBrokerAuto {
		if !interactive || !askBrokerInstall(out) {
			printBrokerLater(out, h, "")
			return nil
		}
	}
	if err := h.install(c, out); err != nil {
		if mode == setupBrokerYes {
			return withExitCode(exitcode.OperationFailed, fmt.Errorf("setup: the system broker was not installed: %w; run later: %s", err, h.laterCommand()))
		}
		fmt.Fprintf(c.ErrOrStderr(), "setup: the system broker was not installed: %v\n", err)
		printBrokerLater(out, h, "")
		return nil
	}
	if !h.installed(llmcontext.DefaultLookup) {
		if mode == setupBrokerYes {
			return withExitCode(exitcode.OperationFailed, fmt.Errorf("setup: the system broker install did not finish; run later: %s", h.laterCommand()))
		}
		printBrokerLater(out, h, "the install did not finish")
		return nil
	}
	fmt.Fprintln(out, "The system broker is installed. Move your keys into it with: keylatch broker adopt")
	return nil
}

// readAnswer reads a line from the shared input; ok is false at the end of the
// input, which is not an answer.
func readAnswer() (line string, ok bool) {
	scannerOnce.Do(func() { sharedScanner = stdinScannerFn() })
	if !sharedScanner.Scan() {
		return "", false
	}
	return strings.TrimRight(sharedScanner.Text(), "\r\n"), true
}

// askBrokerInstall asks the question and reads the answer: an empty line is
// Yes, and a closed input is No, so a run with no one to ask installs nothing.
func askBrokerInstall(out io.Writer) bool {
	fmt.Fprintln(out)
	fmt.Fprint(out, setupBrokerPrompt)
	for {
		line, ok := readAnswer()
		if !ok {
			fmt.Fprintln(out)
			return false
		}
		switch strings.ToLower(strings.TrimSpace(line)) {
		case "", "y", "yes":
			return true
		case "n", "no":
			return false
		}
		fmt.Fprint(out, "Please answer y or n: ")
	}
}

func printBrokerLater(out io.Writer, h brokerSetupHost, reason string) {
	fmt.Fprintln(out)
	if reason != "" {
		fmt.Fprintf(out, "The system broker was not installed (%s). It is the recommended setup: it moves keys out of your account.\n", reason)
	} else {
		fmt.Fprintln(out, "The system broker is not installed. It is the recommended setup: it moves keys out of your account.")
	}
	fmt.Fprintf(out, "Install it later with: %s\nThen run: keylatch broker adopt\n", h.laterCommand())
}
