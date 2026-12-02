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
	goos       string
	elevated   func() bool
	systemd    func() bool
	lookPath   func(string) (string, error)
	executable func() (string, error)
	installed  func(llmcontext.Lookup) bool
	// installHere installs in this process; it is used when already elevated.
	installHere func(*cobra.Command) error
	// runElevated runs a command that asks the system for the privilege
	// (sudo, a UAC prompt) with the terminal of setup.
	runElevated func(c *cobra.Command, name string, args ...string) error
}

var setupBrokerHost = brokerSetupHost{
	goos:     runtime.GOOS,
	elevated: elevated,
	systemd: func() bool {
		_, err := os.Stat("/run/systemd/system")
		return err == nil
	},
	lookPath:   exec.LookPath,
	executable: os.Executable,
	installed:  func(env llmcontext.Lookup) bool { return brokerInstalled(env) },
	installHere: func(c *cobra.Command) error {
		return delegate(c, newSetupBrokerCmd(), nil)
	},
	runElevated: func(c *cobra.Command, name string, args ...string) error {
		cmd := exec.CommandContext(c.Context(), name, args...) //nolint:gosec // name is sudo or powershell, args come from this binary's own path
		cmd.Stdin, cmd.Stdout, cmd.Stderr = c.InOrStdin(), c.OutOrStdout(), c.ErrOrStderr()
		return cmd.Run()
	},
}

// laterCommand is the command that installs the broker from a prompt that has
// the privilege, for the platform.
func (h brokerSetupHost) laterCommand() string {
	if h.goos == "windows" {
		return "keylatch setup broker   (in an elevated prompt)"
	}
	return "sudo keylatch setup broker"
}

// blocker names what this machine lacks for installing the broker from setup,
// or returns "" when setup can do it.
func (h brokerSetupHost) blocker() string {
	switch h.goos {
	case "linux":
		if !h.systemd() {
			return "systemd is not running here"
		}
		if !h.elevated() && !h.has("sudo") {
			return "sudo is not installed"
		}
	case "darwin":
		if !h.elevated() && !h.has("sudo") {
			return "sudo is not installed"
		}
	case "windows":
		if !h.elevated() && !h.has("powershell") {
			return "PowerShell is not available to ask for administrator rights"
		}
	}
	return ""
}

func (h brokerSetupHost) has(tool string) bool {
	_, err := h.lookPath(tool)
	return err == nil
}

// install runs `keylatch setup broker` with the privilege it needs: in this
// process when already elevated, through sudo on Linux and macOS, through a
// UAC prompt on Windows.
func (h brokerSetupHost) install(c *cobra.Command) error {
	if h.elevated() {
		return h.installHere(c)
	}
	self, err := h.executable()
	if err != nil {
		return err
	}
	if h.goos == "windows" {
		script := fmt.Sprintf("Start-Process -FilePath '%s' -ArgumentList 'setup','broker' -Verb RunAs -Wait", strings.ReplaceAll(self, "'", "''"))
		return h.runElevated(c, "powershell", "-NoProfile", "-Command", script)
	}
	return h.runElevated(c, "sudo", self, "setup", "broker")
}

// setupStepBroker offers the system broker at the end of the guided setup. The
// broker is the recommended configuration: it keeps the keys, the policy and
// the audit log out of the account an agent runs in. --broker decides: "yes"
// installs, "no" skips, and "auto" asks a person (default Yes) and, with no one
// to ask, prints the command to run later and continues.
func setupStepBroker(c *cobra.Command, interactive bool) error {
	mode, _ := c.Flags().GetString("broker")
	if mode == "" {
		mode = setupBrokerAuto
	}
	if mode == setupBrokerNo {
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
		if !interactive {
			printBrokerLater(out, h, "")
			return nil
		}
		if !askBrokerInstall(out) {
			printBrokerLater(out, h, "")
			return nil
		}
	}
	if err := h.install(c); err != nil {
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

// askBrokerInstall asks the question and reads the answer; anything but no
// installs.
func askBrokerInstall(out io.Writer) bool {
	fmt.Fprintln(out)
	fmt.Fprint(out, setupBrokerPrompt)
	for {
		switch strings.ToLower(strings.TrimSpace(readLine())) {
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
