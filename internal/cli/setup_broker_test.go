package cli

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/spf13/cobra"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keylatch/keylatch/internal/exitcode"
	"github.com/keylatch/keylatch/internal/llmcontext"
)

// brokerProbes are the answers of the platform probes of one test machine.
type brokerProbes struct {
	goos     string
	elevated bool
	systemd  bool
	tools    []string
	// installs says the broker exists once the install ran.
	installs bool
	// runErr is the failure of the privileged command.
	runErr error
}

// brokerRecorder records what setup ran in place of an install.
type brokerRecorder struct {
	elevated [][]string
	here     int
	done     bool
}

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
		systemd:  func() bool { return p.systemd },
		lookPath: func(name string) (string, error) {
			for _, tool := range p.tools {
				if tool == name {
					return "/usr/bin/" + name, nil
				}
			}
			return "", errors.New("not found")
		},
		executable: func() (string, error) { return `C:\Program Files\o'k\keylatch.exe`, nil },
		installed:  func(llmcontext.Lookup) bool { return rec.done },
		installHere: func(*cobra.Command) error {
			rec.here++
			rec.done = p.installs
			return nil
		},
		runElevated: func(_ *cobra.Command, name string, args ...string) error {
			rec.elevated = append(rec.elevated, append([]string{name}, args...))
			rec.done = p.installs && p.runErr == nil
			return p.runErr
		},
	}
	return rec
}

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

func TestSetupBroker_PromptDefaultsToYesOnEveryOS(t *testing.T) {
	cases := []struct {
		name  string
		p     brokerProbes
		input string
		want  []string
	}{
		{"linux", brokerProbes{goos: "linux", systemd: true, tools: []string{"sudo"}, installs: true}, "\n", []string{"sudo", "/self", "setup", "broker"}},
		{"linux typed yes", brokerProbes{goos: "linux", systemd: true, tools: []string{"sudo"}, installs: true}, "yes\n", []string{"sudo", "/self", "setup", "broker"}},
		{"darwin", brokerProbes{goos: "darwin", tools: []string{"sudo"}, installs: true}, "\n", []string{"sudo", "/self", "setup", "broker"}},
		{"windows", brokerProbes{goos: "windows", tools: []string{"powershell"}, installs: true}, "y\n", []string{"powershell", "-NoProfile", "-Command"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rec := useBrokerHost(t, tc.p)
			setupBrokerHost.executable = func() (string, error) { return "/self", nil }
			withPickerInput(t, tc.input)
			c, out, _ := brokerSetupCmd("")

			require.NoError(t, setupStepBroker(c, true))

			assert.Contains(t, out.String(), "Install the system broker? It moves keys out of your account [Y/n] ")
			require.Len(t, rec.elevated, 1)
			assert.Equal(t, tc.want, rec.elevated[0][:len(tc.want)])
			assert.Contains(t, out.String(), "keylatch broker adopt")
		})
	}
}

func TestSetupBroker_WindowsRelaunchQuotesTheExecutablePath(t *testing.T) {
	rec := useBrokerHost(t, brokerProbes{goos: "windows", tools: []string{"powershell"}, installs: true})
	withPickerInput(t, "\n")
	c, _, _ := brokerSetupCmd("")

	require.NoError(t, setupStepBroker(c, true))

	require.Len(t, rec.elevated, 1)
	script := rec.elevated[0][len(rec.elevated[0])-1]
	assert.Contains(t, script, `-FilePath 'C:\Program Files\o''k\keylatch.exe'`)
	assert.Contains(t, script, "-Verb RunAs -Wait")
}

func TestSetupBroker_ElevatedRunInstallsInThisProcess(t *testing.T) {
	for _, goos := range []string{"linux", "darwin", "windows"} {
		t.Run(goos, func(t *testing.T) {
			rec := useBrokerHost(t, brokerProbes{goos: goos, elevated: true, systemd: true, installs: true})
			withPickerInput(t, "\n")
			c, _, _ := brokerSetupCmd("")

			require.NoError(t, setupStepBroker(c, true))

			assert.Equal(t, 1, rec.here)
			assert.Empty(t, rec.elevated)
		})
	}
}

func TestSetupBroker_PromptNoSkipsAndPrintsTheCommand(t *testing.T) {
	cases := map[string]struct {
		p    brokerProbes
		want string
	}{
		"linux":   {brokerProbes{goos: "linux", systemd: true, tools: []string{"sudo"}}, "sudo keylatch setup broker"},
		"darwin":  {brokerProbes{goos: "darwin", tools: []string{"sudo"}}, "sudo keylatch setup broker"},
		"windows": {brokerProbes{goos: "windows", tools: []string{"powershell"}}, "keylatch setup broker   (in an elevated prompt)"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			rec := useBrokerHost(t, tc.p)
			withPickerInput(t, "n\n")
			c, out, _ := brokerSetupCmd("")

			require.NoError(t, setupStepBroker(c, true))

			assert.Empty(t, rec.elevated)
			assert.Zero(t, rec.here)
			assert.Contains(t, out.String(), "Install it later with: "+tc.want)
		})
	}
}

func TestSetupBroker_MissingPrerequisitesPrintTheCommandAndContinue(t *testing.T) {
	cases := map[string]struct {
		p      brokerProbes
		reason string
		want   string
	}{
		"linux without systemd": {brokerProbes{goos: "linux", tools: []string{"sudo"}}, "systemd is not running here", "sudo keylatch setup broker"},
		"linux without sudo":    {brokerProbes{goos: "linux", systemd: true}, "sudo is not installed", "sudo keylatch setup broker"},
		"darwin without sudo":   {brokerProbes{goos: "darwin"}, "sudo is not installed", "sudo keylatch setup broker"},
		"windows no powershell": {brokerProbes{goos: "windows"}, "PowerShell is not available", "keylatch setup broker"},
	}
	for name, tc := range cases {
		for _, interactive := range []bool{true, false} {
			t.Run(name, func(t *testing.T) {
				rec := useBrokerHost(t, tc.p)
				withPickerInput(t, "")
				c, out, errOut := brokerSetupCmd("")
				w := out
				if !interactive {
					w = errOut
				}

				require.NoError(t, setupStepBroker(c, interactive))

				assert.Empty(t, rec.elevated)
				assert.Contains(t, w.String(), tc.reason)
				assert.Contains(t, w.String(), "Install it later with: "+tc.want)
				assert.NotContains(t, w.String(), "[Y/n]")
			})
		}
	}
}

func TestSetupBroker_AutoWithoutAPromptPrintsTheCommand(t *testing.T) {
	rec := useBrokerHost(t, brokerProbes{goos: "linux", systemd: true, tools: []string{"sudo"}, installs: true})
	c, out, errOut := brokerSetupCmd("auto")

	require.NoError(t, setupStepBroker(c, false))

	assert.Empty(t, rec.elevated)
	assert.Empty(t, out.String(), "the machine-readable stream stays clean")
	assert.Contains(t, errOut.String(), "Install it later with: sudo keylatch setup broker")
	assert.NotContains(t, errOut.String(), "[Y/n]")
}

func TestSetupBroker_YesInstallsWithoutAsking(t *testing.T) {
	cases := map[string]brokerProbes{
		"linux":   {goos: "linux", systemd: true, tools: []string{"sudo"}, installs: true},
		"darwin":  {goos: "darwin", tools: []string{"sudo"}, installs: true},
		"windows": {goos: "windows", tools: []string{"powershell"}, installs: true},
	}
	for name, p := range cases {
		for _, interactive := range []bool{true, false} {
			t.Run(name, func(t *testing.T) {
				rec := useBrokerHost(t, p)
				withPickerInput(t, "")
				c, out, errOut := brokerSetupCmd("yes")

				require.NoError(t, setupStepBroker(c, interactive))

				assert.Len(t, rec.elevated, 1)
				assert.NotContains(t, out.String()+errOut.String(), "[Y/n]")
			})
		}
	}
}

func TestSetupBroker_YesFailsWhereTheInstallCannotRun(t *testing.T) {
	rec := useBrokerHost(t, brokerProbes{goos: "linux", tools: []string{"sudo"}})
	c, _, _ := brokerSetupCmd("yes")

	err := setupStepBroker(c, false)

	require.Error(t, err)
	assert.Contains(t, err.Error(), "systemd is not running here")
	assert.Contains(t, err.Error(), "sudo keylatch setup broker")
	var coded *codedError
	require.ErrorAs(t, err, &coded)
	assert.Equal(t, exitcode.OperationFailed, coded.code)
	assert.Empty(t, rec.elevated)
}

func TestSetupBroker_YesFailsWhenTheInstallFails(t *testing.T) {
	useBrokerHost(t, brokerProbes{goos: "darwin", tools: []string{"sudo"}, runErr: errors.New("exit status 1")})
	c, _, _ := brokerSetupCmd("yes")

	err := setupStepBroker(c, false)

	require.Error(t, err)
	assert.Contains(t, err.Error(), "exit status 1")
	assert.Contains(t, err.Error(), "run later: sudo keylatch setup broker")
}

func TestSetupBroker_FailedInstallFromThePromptContinues(t *testing.T) {
	useBrokerHost(t, brokerProbes{goos: "darwin", tools: []string{"sudo"}, runErr: errors.New("exit status 1")})
	withPickerInput(t, "\n")
	c, out, errOut := brokerSetupCmd("")

	require.NoError(t, setupStepBroker(c, true))

	assert.Contains(t, errOut.String(), "exit status 1")
	assert.Contains(t, out.String(), "Install it later with: sudo keylatch setup broker")
}

func TestSetupBroker_NoNeverProbesOrInstalls(t *testing.T) {
	rec := useBrokerHost(t, brokerProbes{goos: "linux", systemd: true, tools: []string{"sudo"}, installs: true})
	c, out, errOut := brokerSetupCmd("no")

	require.NoError(t, setupStepBroker(c, true))

	assert.Empty(t, rec.elevated)
	assert.Empty(t, out.String()+errOut.String())
}

func TestSetupBroker_AnInstalledBrokerIsLeftAlone(t *testing.T) {
	rec := useBrokerHost(t, brokerProbes{goos: "linux", systemd: true, tools: []string{"sudo"}})
	rec.done = true
	c, out, _ := brokerSetupCmd("yes")

	require.NoError(t, setupStepBroker(c, true))

	assert.Empty(t, rec.elevated)
	assert.Contains(t, out.String(), "The system broker is installed.")
}

func TestSetupBroker_UnsupportedPlatformIsSkipped(t *testing.T) {
	useBrokerHost(t, brokerProbes{goos: "plan9"})
	c, out, errOut := brokerSetupCmd("yes")

	require.NoError(t, setupStepBroker(c, true))

	assert.Empty(t, out.String()+errOut.String())
}

func TestSetupBroker_PromptRepeatsUntilItGetsAnAnswer(t *testing.T) {
	rec := useBrokerHost(t, brokerProbes{goos: "darwin", tools: []string{"sudo"}, installs: true})
	withPickerInput(t, "maybe\nn\n")
	c, out, _ := brokerSetupCmd("")

	require.NoError(t, setupStepBroker(c, true))

	assert.Empty(t, rec.elevated)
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

func TestSetupBroker_FlagRejectsOtherValues(t *testing.T) {
	_, err := runCLI(t, "setup", "--broker=maybe")

	require.Error(t, err)
	assert.Contains(t, err.Error(), "--broker takes auto, yes or no")
}
