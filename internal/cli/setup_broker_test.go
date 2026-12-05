package cli

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os/exec"
	"slices"
	"strings"
	"testing"

	"github.com/spf13/cobra"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keylatch/keylatch/internal/brokerd"
	"github.com/keylatch/keylatch/internal/exitcode"
	"github.com/keylatch/keylatch/internal/llmcontext"
)

// brokerHostReached is the panic of the host every test in this package starts
// with: a run that would elevate or install stops loudly instead of touching
// the machine.
const brokerHostReached = "a test reached the real system broker install"

// init runs before any test, so no test, in this file or another, starts with
// the real host. The stub machine has no systemd, so a scripted answer that
// would mean Yes never reaches an install; it only prints the later command.
func init() {
	setupBrokerHost = brokerSetupHost{
		goos:        "linux",
		elevated:    func() bool { return false },
		platform:    func() error { return &brokerd.PlatformError{Reason: "systemd is not running here"} },
		sudo:        func() string { return "" },
		powershell:  func() string { return "" },
		trusted:     func(string) (string, bool) { return "", false },
		executable:  func() (string, error) { return "/usr/bin/keylatch", nil },
		llmSession:  func() bool { return false },
		terminal:    func() bool { return true },
		childEnv:    func(string) []string { return nil },
		installed:   func(llmcontext.Lookup) bool { return false },
		installHere: func(*cobra.Command, io.Writer) error { panic(brokerHostReached) },
		run:         func(*exec.Cmd) error { panic(brokerHostReached) },
	}
}

func TestSetupBroker_TestsRunOnAHostThatCannotInstall(t *testing.T) {
	assert.PanicsWithValue(t, brokerHostReached, func() { _ = setupBrokerHost.run(nil) })
	assert.PanicsWithValue(t, brokerHostReached, func() { _ = setupBrokerHost.installHere(nil, nil) })
}

// brokerProbes are the answers of the platform probes of one test machine.
type brokerProbes struct {
	goos       string
	elevated   bool
	systemd    bool
	sudo       bool
	powershell bool
	// untrusted says another user can change the keylatch binary.
	untrusted bool
	// llm says an AI session runs the command; noTerminal says standard
	// input is not a terminal.
	llm, noTerminal bool
	// installs says the broker exists once the install ran.
	installs bool
	// runErr is the failure of the privileged command.
	runErr error
}

// brokerRecorder records what setup ran in place of an install.
type brokerRecorder struct {
	cmds []*exec.Cmd
	here int
	done bool
}

const (
	brokerInstallerOutput = "installer output\n"
	// brokerLinkPath is what the system reports as the executable; the trust
	// check resolves it to brokerResolvedPath, the file that is run.
	brokerLinkPath     = "/home/user/bin/keylatch"
	brokerResolvedPath = "/opt/keylatch/bin/keylatch"
	brokerChildMarker  = "CHILD_ENV=fixed"
)

// useBrokerHost replaces the machine probes and the install for one test, so
// nothing touches the real system.
func useBrokerHost(t *testing.T, p brokerProbes) *brokerRecorder {
	t.Helper()
	rec := &brokerRecorder{}
	prev := setupBrokerHost
	t.Cleanup(func() { setupBrokerHost = prev })
	setupBrokerHost = brokerSetupHost{
		goos:     p.goos,
		elevated: func() bool { return p.elevated },
		platform: func() error {
			if p.goos == "linux" && !p.systemd {
				return &brokerd.PlatformError{Reason: "systemd is not running here"}
			}
			return nil
		},
		sudo: func() string {
			if p.sudo {
				return "/usr/bin/sudo"
			}
			return ""
		},
		powershell: func() string {
			if p.powershell {
				return `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`
			}
			return ""
		},
		trusted: func(path string) (string, bool) {
			if p.untrusted {
				return "", false
			}
			return brokerResolvedPath, true
		},
		executable: func() (string, error) { return brokerLinkPath, nil },
		llmSession: func() bool { return p.llm },
		terminal:   func() bool { return !p.noTerminal },
		childEnv: func(self string) []string {
			return []string{brokerChildMarker, setupBrokerExeVar + "=" + self}
		},
		installed: func(llmcontext.Lookup) bool { return rec.done },
		installHere: func(_ *cobra.Command, out io.Writer) error {
			rec.here++
			rec.done = p.installs
			_, _ = io.WriteString(out, brokerInstallerOutput)
			return nil
		},
		run: func(cmd *exec.Cmd) error {
			rec.cmds = append(rec.cmds, cmd)
			rec.done = p.installs && p.runErr == nil
			_, _ = io.WriteString(cmd.Stdout, brokerInstallerOutput)
			return p.runErr
		},
	}
	return rec
}

// brokerSetupCmd is a setup command whose --broker flag is set only when mode
// is not empty, as it is when the person typed it.
func brokerSetupCmd(mode string) (*cobra.Command, *bytes.Buffer, *bytes.Buffer) {
	c := &cobra.Command{Use: "setup"}
	c.Flags().String("broker", setupBrokerAuto, "")
	if mode != "" {
		_ = c.Flags().Set("broker", mode)
	}
	var out, errOut bytes.Buffer
	c.SetOut(&out)
	c.SetErr(&errOut)
	c.SetContext(context.Background())
	return c, &out, &errOut
}

var (
	linuxProbes   = brokerProbes{goos: "linux", systemd: true, sudo: true, installs: true}
	darwinProbes  = brokerProbes{goos: "darwin", sudo: true, installs: true}
	windowsProbes = brokerProbes{goos: "windows", powershell: true, installs: true}
)

func TestSetupBroker_PromptDefaultsToYesOnEveryOS(t *testing.T) {
	cases := []struct {
		name  string
		p     brokerProbes
		input string
	}{
		{"linux", linuxProbes, "\n"},
		{"linux typed yes", linuxProbes, "yes\n"},
		{"darwin", darwinProbes, "\n"},
		{"windows", windowsProbes, "y\n"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rec := useBrokerHost(t, tc.p)
			withPickerInput(t, tc.input)
			c, out, _ := brokerSetupCmd("")

			require.NoError(t, setupStepBroker(c, true))

			assert.Contains(t, out.String(), "Install the system broker? It moves keys out of your account [Y/n] ")
			require.Len(t, rec.cmds, 1)
			assert.Contains(t, out.String(), brokerInstallerOutput)
			assert.Contains(t, out.String(), "keylatch broker adopt")
		})
	}
}

func TestSetupBroker_SudoRunsFromItsFixedPath(t *testing.T) {
	for _, p := range []brokerProbes{linuxProbes, darwinProbes} {
		t.Run(p.goos, func(t *testing.T) {
			rec := useBrokerHost(t, p)
			withPickerInput(t, "\n")
			c, _, _ := brokerSetupCmd("")

			require.NoError(t, setupStepBroker(c, true))

			require.Len(t, rec.cmds, 1)
			assert.Equal(t, "/usr/bin/sudo", rec.cmds[0].Path)
			assert.Equal(t, []string{"-k", brokerResolvedPath, "setup", "broker"}, rec.cmds[0].Args[1:], "sudo always asks for the password and runs the file that was checked")
			assert.Equal(t, []string{brokerChildMarker, setupBrokerExeVar + "=" + brokerResolvedPath}, rec.cmds[0].Env)
		})
	}
}

func TestSetupBroker_WindowsPathReachesPowerShellAsData(t *testing.T) {
	for _, exe := range []string{`C:\Program Files\o'k\keylatch.exe`, `C:\Users\O’Brien\keylatch.exe`, `C:\Users\‘x‚\keylatch.exe`} {
		t.Run(exe, func(t *testing.T) {
			rec := useBrokerHost(t, windowsProbes)
			setupBrokerHost.executable = func() (string, error) { return exe, nil }
			setupBrokerHost.trusted = func(path string) (string, bool) { return path, true }
			withPickerInput(t, "\n")
			c, _, _ := brokerSetupCmd("")

			require.NoError(t, setupStepBroker(c, true))

			require.Len(t, rec.cmds, 1)
			cmd := rec.cmds[0]
			assert.Equal(t, `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`, cmd.Path)
			script := cmd.Args[len(cmd.Args)-1]
			assert.NotContains(t, script, exe)
			assert.NotContains(t, script, "Brien")
			assert.Contains(t, script, "-FilePath $env:"+setupBrokerExeVar)
			assert.Contains(t, script, "-Verb RunAs -Wait -PassThru")
			assert.Contains(t, script, "exit $p.ExitCode")
			assert.True(t, slices.Contains(cmd.Env, setupBrokerExeVar+"="+exe))
			assert.True(t, slices.Contains(cmd.Env, brokerChildMarker))
		})
	}
}

func TestSetupBroker_ElevatedRunInstallsInThisProcess(t *testing.T) {
	for _, goos := range []string{"linux", "darwin", "windows"} {
		t.Run(goos, func(t *testing.T) {
			rec := useBrokerHost(t, brokerProbes{goos: goos, elevated: true, systemd: true, installs: true})
			withPickerInput(t, "\n")
			c, _, _ := brokerSetupCmd("")

			require.NoError(t, setupStepBroker(c, true))

			assert.Equal(t, 1, rec.here)
			assert.Empty(t, rec.cmds)
		})
	}
}

func TestSetupBroker_PromptNoSkipsAndPrintsTheCommand(t *testing.T) {
	cases := map[string]struct {
		p    brokerProbes
		want string
	}{
		"linux":   {linuxProbes, "sudo keylatch setup broker"},
		"darwin":  {darwinProbes, "sudo keylatch setup broker"},
		"windows": {windowsProbes, "keylatch setup broker   (in an elevated prompt)"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			rec := useBrokerHost(t, tc.p)
			withPickerInput(t, "n\n")
			c, out, _ := brokerSetupCmd("")

			require.NoError(t, setupStepBroker(c, true))

			assert.Empty(t, rec.cmds)
			assert.Zero(t, rec.here)
			assert.Contains(t, out.String(), "Install it later with: "+tc.want)
		})
	}
}

func TestSetupBroker_ClosedInputIsNoNeverYes(t *testing.T) {
	for _, p := range []brokerProbes{linuxProbes, darwinProbes, windowsProbes} {
		t.Run(p.goos, func(t *testing.T) {
			rec := useBrokerHost(t, p)
			withPickerInput(t, "")
			c, out, _ := brokerSetupCmd("")

			require.NoError(t, setupStepBroker(c, true))

			assert.Empty(t, rec.cmds)
			assert.Zero(t, rec.here)
			assert.Contains(t, out.String(), "Install it later with:")
		})
	}
}

func TestSetupBroker_MissingPrerequisitesPrintTheCommandAndContinue(t *testing.T) {
	cases := map[string]struct {
		p      brokerProbes
		reason string
		want   string
	}{
		"linux without sudo":     {brokerProbes{goos: "linux", systemd: true}, "sudo is not installed", "sudo keylatch setup broker"},
		"linux user binary":      {brokerProbes{goos: "linux", systemd: true, sudo: true, untrusted: true}, "other users can change it", "sudo keylatch setup broker"},
		"darwin without sudo":    {brokerProbes{goos: "darwin"}, "sudo is not installed", "sudo keylatch setup broker"},
		"darwin user binary":     {brokerProbes{goos: "darwin", sudo: true, untrusted: true}, "other users can change it", "sudo keylatch setup broker"},
		"windows no powershell":  {brokerProbes{goos: "windows"}, "PowerShell is not available", "keylatch setup broker"},
		"windows user directory": {brokerProbes{goos: "windows", powershell: true, untrusted: true}, "other users can change it", "keylatch setup broker"},
	}
	for name, tc := range cases {
		for _, interactive := range []bool{true, false} {
			t.Run(name, func(t *testing.T) {
				rec := useBrokerHost(t, tc.p)
				withPickerInput(t, "")
				c, out, errOut := brokerSetupCmd("auto")
				w := out
				if !interactive {
					w = errOut
				}

				require.NoError(t, setupStepBroker(c, interactive))

				assert.Empty(t, rec.cmds)
				assert.Contains(t, w.String(), tc.reason)
				assert.Contains(t, w.String(), "Install it later with: "+tc.want)
				assert.NotContains(t, w.String(), "[Y/n]")
			})
		}
	}
}

// Without systemd the broker cannot run, so setup offers nothing to install
// later: it says what in-user mode protects and what it does not, and
// completes. Asking for the broker outright fails with the same text.
func TestSetupBroker_WithoutSystemdExplainsInUserModeAndCompletes(t *testing.T) {
	for _, interactive := range []bool{true, false} {
		for _, p := range []brokerProbes{{goos: "linux", sudo: true}, {goos: "linux", sudo: true, elevated: true}, {goos: "linux", llm: true}} {
			rec := useBrokerHost(t, p)
			withPickerInput(t, "y\n")
			c, out, errOut := brokerSetupCmd("auto")
			w := out
			if !interactive {
				w = errOut
			}

			require.NoError(t, setupStepBroker(c, interactive))

			assert.Empty(t, rec.cmds)
			assert.Zero(t, rec.here)
			got := w.String()
			assert.Contains(t, got, "The system broker needs systemd, and systemd is not running here.")
			assert.Contains(t, got, brokerd.InUserModeExplanation)
			assert.Contains(t, got, "Setup is complete in in-user mode.")
			assert.NotContains(t, got, "[Y/n]")
			assert.NotContains(t, got, "Install it later with")
		}
	}

	rec := useBrokerHost(t, brokerProbes{goos: "linux", sudo: true})
	c, _, _ := brokerSetupCmd("yes")
	err := setupStepBroker(c, true)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "the system broker needs systemd")
	assert.Contains(t, err.Error(), "in-user mode")
	assert.Empty(t, rec.cmds)
}

func TestSetupBroker_ElevatedRunStillNeedsATrustedBinary(t *testing.T) {
	rec := useBrokerHost(t, brokerProbes{goos: "darwin", elevated: true, untrusted: true, installs: true})
	withPickerInput(t, "\n")
	c, out, _ := brokerSetupCmd("")

	require.NoError(t, setupStepBroker(c, true))

	assert.Zero(t, rec.here, "an elevated setup must not register a service from a path others can change")
	assert.Contains(t, out.String(), "other users can change it")
	assert.Contains(t, out.String(), "Install it later with: sudo keylatch setup broker")
}

func TestSetupBroker_NoOneApprovesFromAnAISessionOrWithoutATerminal(t *testing.T) {
	cases := map[string]brokerProbes{
		"linux AI session":    {goos: "linux", systemd: true, sudo: true, llm: true},
		"darwin AI session":   {goos: "darwin", sudo: true, llm: true},
		"windows AI session":  {goos: "windows", powershell: true, llm: true},
		"elevated AI session": {goos: "linux", systemd: true, elevated: true, llm: true},
		"linux no terminal":   {goos: "linux", systemd: true, sudo: true, noTerminal: true},
		"darwin no terminal":  {goos: "darwin", sudo: true, noTerminal: true},
	}
	for name, p := range cases {
		t.Run(name, func(t *testing.T) {
			rec := useBrokerHost(t, p)
			withPickerInput(t, "")
			c, _, errOut := brokerSetupCmd("yes")

			err := setupStepBroker(c, false)

			var cliErr *CLIError
			require.ErrorAs(t, err, &cliErr)
			assert.Contains(t, err.Error(), "run it yourself: ")
			assert.Empty(t, rec.cmds)
			assert.Zero(t, rec.here)
			assert.Empty(t, errOut.String())

			c, out, _ := brokerSetupCmd("auto")
			require.NoError(t, setupStepBroker(c, true))
			assert.Empty(t, rec.cmds)
			assert.Zero(t, rec.here)
			assert.Contains(t, out.String(), "Install it later with:")
			assert.NotContains(t, out.String(), "[Y/n]")
		})
	}
}

func TestSetupBroker_ElevatedOrWindowsNeedNoTerminal(t *testing.T) {
	rec := useBrokerHost(t, brokerProbes{goos: "linux", systemd: true, elevated: true, noTerminal: true, installs: true})
	c, _, _ := brokerSetupCmd("yes")
	require.NoError(t, setupStepBroker(c, false))
	assert.Equal(t, 1, rec.here)

	rec = useBrokerHost(t, brokerProbes{goos: "windows", powershell: true, noTerminal: true, installs: true})
	c, _, _ = brokerSetupCmd("yes")
	require.NoError(t, setupStepBroker(c, false))
	assert.Len(t, rec.cmds, 1)
}

func TestSetupBroker_ScriptedAutoPrintsTheCommandOnlyWhenAsked(t *testing.T) {
	rec := useBrokerHost(t, linuxProbes)
	c, out, errOut := brokerSetupCmd("auto")

	require.NoError(t, setupStepBroker(c, false))

	assert.Empty(t, rec.cmds)
	assert.Empty(t, out.String(), "the machine-readable stream stays clean")
	assert.Contains(t, errOut.String(), "Install it later with: sudo keylatch setup broker")
	assert.NotContains(t, errOut.String(), "[Y/n]")

	c, out, errOut = brokerSetupCmd("")
	require.NoError(t, setupStepBroker(c, false))
	assert.Empty(t, out.String()+errOut.String(), "a scripted run that did not mention --broker keeps its output")
}

func TestSetupBroker_YesInstallsWithoutAsking(t *testing.T) {
	for _, p := range []brokerProbes{linuxProbes, darwinProbes, windowsProbes} {
		for _, interactive := range []bool{true, false} {
			t.Run(p.goos, func(t *testing.T) {
				rec := useBrokerHost(t, p)
				withPickerInput(t, "")
				c, out, errOut := brokerSetupCmd("yes")

				require.NoError(t, setupStepBroker(c, interactive))

				assert.Len(t, rec.cmds, 1)
				assert.NotContains(t, out.String()+errOut.String(), "[Y/n]")
			})
		}
	}
}

func TestSetupBroker_ScriptedInstallKeepsStdoutClean(t *testing.T) {
	for _, p := range []brokerProbes{linuxProbes, windowsProbes, {goos: "linux", elevated: true, systemd: true, installs: true}} {
		t.Run(p.goos, func(t *testing.T) {
			useBrokerHost(t, p)
			c, out, errOut := brokerSetupCmd("yes")

			require.NoError(t, setupStepBroker(c, false))

			assert.Empty(t, out.String())
			assert.Contains(t, errOut.String(), brokerInstallerOutput)
		})
	}
}

func TestSetupBroker_YesFailsWhereTheInstallCannotRun(t *testing.T) {
	rec := useBrokerHost(t, brokerProbes{goos: "linux", systemd: true})
	c, _, _ := brokerSetupCmd("yes")

	err := setupStepBroker(c, false)

	require.Error(t, err)
	assert.Contains(t, err.Error(), "sudo is not installed")
	assert.Contains(t, err.Error(), "sudo keylatch setup broker")
	var coded *codedError
	require.ErrorAs(t, err, &coded)
	assert.Equal(t, exitcode.OperationFailed, coded.code)
	assert.Empty(t, rec.cmds)
}

func TestSetupBroker_YesFailsWhenTheInstallFails(t *testing.T) {
	for _, p := range []brokerProbes{darwinProbes, windowsProbes} {
		t.Run(p.goos, func(t *testing.T) {
			p.runErr = errors.New("exit status 1")
			useBrokerHost(t, p)
			c, _, _ := brokerSetupCmd("yes")

			err := setupStepBroker(c, false)

			require.Error(t, err)
			assert.Contains(t, err.Error(), "exit status 1")
			assert.Contains(t, err.Error(), "run later:")
		})
	}
}

func TestSetupBroker_YesFailsWhenTheBrokerStillIsNotThere(t *testing.T) {
	p := darwinProbes
	p.installs = false
	useBrokerHost(t, p)
	c, _, _ := brokerSetupCmd("yes")

	err := setupStepBroker(c, false)

	require.Error(t, err)
	assert.Contains(t, err.Error(), "did not finish")
}

func TestSetupBroker_FailedInstallFromThePromptContinues(t *testing.T) {
	p := darwinProbes
	p.runErr = errors.New("exit status 1")
	useBrokerHost(t, p)
	withPickerInput(t, "\n")
	c, out, errOut := brokerSetupCmd("")

	require.NoError(t, setupStepBroker(c, true))

	assert.Contains(t, errOut.String(), "exit status 1")
	assert.Contains(t, out.String(), "Install it later with: sudo keylatch setup broker")
}

func TestSetupBroker_NoNeverProbesOrInstalls(t *testing.T) {
	rec := useBrokerHost(t, linuxProbes)
	c, out, errOut := brokerSetupCmd("no")

	require.NoError(t, setupStepBroker(c, true))

	assert.Empty(t, rec.cmds)
	assert.Empty(t, out.String()+errOut.String())
}

func TestSetupBroker_AnInstalledBrokerIsLeftAlone(t *testing.T) {
	rec := useBrokerHost(t, linuxProbes)
	rec.done = true
	c, out, _ := brokerSetupCmd("yes")

	require.NoError(t, setupStepBroker(c, true))

	assert.Empty(t, rec.cmds)
	assert.Contains(t, out.String(), "The system broker is installed.")
}

func TestSetupBroker_UnsupportedPlatformIsSkipped(t *testing.T) {
	useBrokerHost(t, brokerProbes{goos: "solaris"})
	c, out, errOut := brokerSetupCmd("yes")

	require.NoError(t, setupStepBroker(c, true))

	assert.Empty(t, out.String()+errOut.String())
}

func TestSetupBroker_PromptRepeatsUntilItGetsAnAnswer(t *testing.T) {
	rec := useBrokerHost(t, darwinProbes)
	withPickerInput(t, "maybe\nn\n")
	c, out, _ := brokerSetupCmd("")

	require.NoError(t, setupStepBroker(c, true))

	assert.Empty(t, rec.cmds)
	assert.Equal(t, 1, strings.Count(out.String(), "Please answer y or n"))
}

func TestSetupBroker_FlagIsOnTheGuidedSetupOnly(t *testing.T) {
	root := NewRootCommand()
	setup, _, err := root.Find([]string{"setup"})
	require.NoError(t, err)
	f := setup.Flags().Lookup("broker")
	require.NotNil(t, f)
	assert.Equal(t, setupBrokerAuto, f.DefValue)
	for _, sub := range setup.Commands() {
		assert.Nil(t, sub.Flags().Lookup("broker"), sub.Name())
	}
}

func TestSetupBroker_FlagRejectsOtherValuesAndHeadlessYes(t *testing.T) {
	_, err := runCLI(t, "setup", "--broker=maybe")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "--broker takes auto, yes or no")

	_, err = runCLI(t, "setup", "--headless", "--broker=yes", "--backend=file")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "--broker=yes cannot be combined with --headless")
}
