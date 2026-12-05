package cli

import (
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"runtime"
	"strings"

	"github.com/spf13/cobra"
	"golang.org/x/term"

	"github.com/keylatch/keylatch/internal/brokerd"
	"github.com/keylatch/keylatch/internal/exitcode"
	"github.com/keylatch/keylatch/internal/llmcontext"
	"github.com/keylatch/keylatch/internal/onboarding"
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
	// platform reports whether the system broker can run here at all; its
	// error explains the in-user fallback (Linux without systemd).
	platform func() error
	// sudo and powershell return the absolute path of the tool that asks for
	// the privilege, or "" when the system has none. They never search PATH:
	// the program that gains administrator rights must not be one a user
	// directory can shadow.
	sudo       func() string
	powershell func() string
	// trusted resolves path to the file it really names and reports that only
	// the administrator can change that file and every directory above it, so
	// running it with more rights hands nobody anything. The resolved path is
	// the one that is run.
	trusted    func(path string) (string, bool)
	executable func() (string, error)
	// llmSession reports an AI session; terminal reports that standard input
	// is a person's terminal, where the password prompt can be answered.
	llmSession func() bool
	terminal   func() bool
	// childEnv is the whole environment of the privileged child.
	childEnv  func(self string) []string
	installed func(llmcontext.Lookup) bool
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
	goos:       runtime.GOOS,
	elevated:   elevated,
	platform:   brokerd.CheckPlatform,
	sudo:       systemSudo,
	powershell: systemPowerShell,
	trusted:    trustedExecutable,
	executable: os.Executable,
	llmSession: func() bool { return llmcontext.IsLLMSession(llmcontext.DefaultLookup) },
	terminal:   func() bool { return term.IsTerminal(int(os.Stdin.Fd())) },
	childEnv:   elevatedEnv,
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

// consentBlocker names why no person can approve the install here, or returns
// "". An AI session never approves it, and sudo's password prompt needs a
// terminal; with neither, a cached sudo ticket would install without consent.
func (h brokerSetupHost) consentBlocker() string {
	if h.llmSession() {
		return "an AI session is running this command, and only you can approve the install"
	}
	if h.goos != "windows" && !h.elevated() && !h.terminal() {
		return "there is no terminal to ask for your password"
	}
	return ""
}

// prepare returns the resolved path of the executable the install runs, or
// the reason setup cannot install the broker on this machine. The executable
// must be one only the administrator can change, whether it is run through
// sudo or registered as a service by an already elevated setup.
func (h brokerSetupHost) prepare() (self, reason string) {
	if !h.elevated() {
		if h.goos == "windows" {
			if h.powershell() == "" {
				return "", "PowerShell is not available to ask for administrator rights"
			}
		} else if h.sudo() == "" {
			return "", "sudo is not installed"
		}
	}
	exe, err := h.executable()
	if err == nil {
		var ok bool
		if self, ok = h.trusted(exe); ok {
			return self, ""
		}
	}
	return "", "keylatch is installed where other users can change it, so setup does not run it with more rights"
}

// install runs `keylatch setup broker` for the executable prepare resolved,
// with the privilege it needs: in this process when already elevated, through
// sudo on Linux and macOS (always asking for the password), through a UAC
// prompt on Windows. The privileged child gets a fixed environment, not the
// caller's. Its output goes to out.
func (h brokerSetupHost) install(c *cobra.Command, out io.Writer, self string) error {
	if h.elevated() {
		return h.installHere(c, out)
	}
	var cmd *exec.Cmd
	if h.goos == "windows" {
		cmd = exec.CommandContext(c.Context(), h.powershell(), "-NoProfile", "-NonInteractive", "-Command", setupBrokerElevateScript) //nolint:gosec // the tool is a fixed system path and the script holds no input
	} else {
		cmd = exec.CommandContext(c.Context(), h.sudo(), "-k", self, "setup", "broker") //nolint:gosec // the tool is a fixed system path and prepare checked the binary
	}
	cmd.Env = h.childEnv(self)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = c.InOrStdin(), out, c.ErrOrStderr()
	return h.run(cmd)
}

// validateSetupBrokerFlag rejects a --broker value setup does not know.
func validateSetupBrokerFlag(c *cobra.Command, _ []string) error {
	mode, _ := c.Flags().GetString("broker")
	switch mode {
	case setupBrokerAuto, setupBrokerNo, setupBrokerYes:
		return nil
	}
	return withExitCode(exitcode.UserError, onboarding.ErrSetupFlag.With(fmt.Errorf("--broker takes auto, yes or no, not %q", mode)))
}

// stepBroker is the broker step: --broker decides whether to install it, ask,
// or print the command for later. A broker that is installed afterwards counts
// as done; anything else is skipped, with the way to install it.
func (r *setupRun) stepBroker() error {
	text := r.flow.Text(onboarding.StepBroker)
	if r.o.interactive {
		r.say("%s", text.Hint)
	}
	if mode, _ := r.c.Flags().GetString("broker"); mode == setupBrokerYes {
		if err := setupBrokerHost.platform(); err != nil {
			return withExitCode(exitcode.OperationFailed, onboarding.ErrBrokerUnavailable.With(err))
		}
	}
	if err := setupStepBroker(r.c, r.o.interactive); err != nil {
		var n *onboarding.NextStepError
		if errors.As(err, &n) {
			return err
		}
		return withExitCode(exitcode.OperationFailed, onboarding.ErrBrokerInstallFailed.With(err))
	}
	if setupBrokerHost.installed(llmcontext.DefaultLookup) {
		r.flow.Record(onboarding.StepBroker, onboarding.Observation{Status: onboarding.StatusDone})
		return nil
	}
	r.flow.Record(onboarding.StepBroker, onboarding.Observation{Status: onboarding.StatusSkipped})
	if mode, _ := r.c.Flags().GetString("broker"); mode == setupBrokerNo {
		r.say("%s", text.Skipped)
	}
	return nil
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
	// Without what the broker needs, in-user mode is the supported setup:
	// setup says what it protects and what it does not, and completes.
	if err := h.platform(); err != nil {
		if mode == setupBrokerYes {
			return withExitCode(exitcode.OperationFailed, fmt.Errorf("setup: %w", err))
		}
		fmt.Fprintln(out)
		fmt.Fprint(out, upperFirst(err.Error()))
		fmt.Fprintln(out, "Setup is complete in in-user mode.")
		return nil
	}
	if reason := h.consentBlocker(); reason != "" {
		if mode == setupBrokerYes {
			return NewUsageError("setup: --broker=yes needs you at the keyboard: %s; run it yourself: %s", reason, h.laterCommand())
		}
		printBrokerLater(out, h, reason)
		return nil
	}
	self, reason := h.prepare()
	if reason != "" {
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
	if err := h.install(c, out, self); err != nil {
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

// upperFirst starts s with a capital letter, for an error printed as a sentence.
func upperFirst(s string) string {
	if s == "" {
		return s
	}
	return strings.ToUpper(s[:1]) + s[1:]
}
