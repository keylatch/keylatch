package cli

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/spf13/cobra"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keylatch/keylatch/internal/exitcode"
)

func lifecycleCmd() (*cobra.Command, *bytes.Buffer) {
	var out bytes.Buffer
	c := &cobra.Command{Use: "x"}
	c.SetOut(&out)
	c.SetContext(context.Background())
	return c, &out
}

func setElevated(t *testing.T, v bool) {
	t.Helper()
	prev := processElevated
	processElevated = func() bool { return v }
	t.Cleanup(func() { processElevated = prev })
}

func TestBrokerLifecycleCommandsNameTheServiceManager(t *testing.T) {
	restart, err := brokerRestartCommands()
	require.NoError(t, err)
	remove, err := brokerRemoveCommands()
	require.NoError(t, err)
	flat := func(steps []brokerStep) string {
		var lines []string
		for _, s := range steps {
			lines = append(lines, s.describe())
		}
		return strings.Join(lines, "\n")
	}
	switch runtime.GOOS {
	case "linux":
		assert.Contains(t, flat(restart), "/usr/bin/systemctl restart keylatchd.service")
		assert.Contains(t, flat(restart), "/usr/bin/systemctl try-restart keylatch-sandbox.service")
		assert.Contains(t, flat(remove), "/usr/bin/systemctl disable --now keylatchd.socket keylatchd.service keylatch-sandbox.socket keylatch-sandbox.service")
		assert.Contains(t, flat(remove), "/usr/bin/systemctl daemon-reload")
	case "darwin":
		assert.Contains(t, flat(restart), "/bin/launchctl kickstart -k system/dev.keylatch.broker")
		assert.Contains(t, flat(restart), "restart the sandbox helper if it is running")
		assert.Contains(t, flat(remove), "/bin/launchctl bootout system/dev.keylatch.sandbox")
		assert.Contains(t, flat(remove), "/Library/LaunchDaemons/dev.keylatch.sandbox.plist")
	case "windows":
		assert.Contains(t, flat(restart), "Restart-Service keylatch")
		assert.Contains(t, flat(remove), "sc.exe stop")
		assert.Contains(t, flat(remove), "sc.exe delete")
	}
	// The paths are those of the OS the steps are for: slash paths, or drive paths on Windows.
	isAbs := path.IsAbs
	if runtime.GOOS == "windows" {
		isAbs = filepath.IsAbs
	}
	for _, steps := range [][]brokerStep{restart, remove} {
		for _, s := range steps {
			if s.do != nil {
				assert.NotEmpty(t, s.what)
				continue
			}
			require.NotEmpty(t, s.argv)
			assert.True(t, isAbs(s.argv[0]), "%v runs a program by its absolute path, since it runs as root", s.argv)
			for _, shell := range []string{"sh", "bash", "zsh", "cmd.exe"} {
				assert.NotEqual(t, shell, filepath.Base(s.argv[0]), "no step runs a shell: %v", s.argv)
			}
		}
	}
}

func TestRunPrivilegedPrintsTheStepsWhenNotElevated(t *testing.T) {
	setElevated(t, false)
	c, out := lifecycleCmd()
	err := runPrivileged(c, []brokerStep{argvStep("/opt/first-step", "--now"), argvStep("/opt/second-step")})
	assertSecurityBlock(t, err)
	assert.Contains(t, out.String(), "  /opt/first-step --now\n")
	assert.Contains(t, out.String(), "  /opt/second-step\n")
	assert.NotContains(t, out.String(), "+ ", "nothing is run")
}

func TestRunPrivilegedRunsEachStepAndStopsAtTheFirstFailure(t *testing.T) {
	setElevated(t, true)
	self, err := os.Executable()
	require.NoError(t, err)

	c, out := lifecycleCmd()
	require.NoError(t, runPrivileged(c, []brokerStep{argvStep(self, "-test.run=^$")}))
	assert.Contains(t, out.String(), "+ "+argvStep(self, "-test.run=^$").describe())

	c, out = lifecycleCmd()
	err = runPrivileged(c, []brokerStep{argvStep("/keylatch-no-such-program"), argvStep(self, "-test.run=^$")})
	require.Error(t, err)
	assert.Equal(t, exitcode.OperationFailed, caExitCode(err))
	assert.Contains(t, err.Error(), "keylatch-no-such-program")
	assert.Equal(t, 1, strings.Count(out.String(), "+ "), "the step after a failure does not run")

	// A step that may fail does not stop the ones after it, and Go code runs as a step.
	c, out = lifecycleCmd()
	ran := false
	require.NoError(t, runPrivileged(c, []brokerStep{
		{argv: []string{"/keylatch-no-such-program"}, tolerant: true},
		{what: "do it in Go", do: func(context.Context, io.Writer) error { ran = true; return nil }},
	}))
	assert.True(t, ran)
	assert.Contains(t, out.String(), "+ do it in Go")

	// A step that is Go code and fails stops the steps after it.
	c, _ = lifecycleCmd()
	err = runPrivileged(c, []brokerStep{
		{what: "wait", do: func(context.Context, io.Writer) error { return errors.New("a job is still loaded") }},
		argvStep(self, "-test.run=^$"),
	})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "a job is still loaded")

	// When it cannot run them, a step that is Go code is offered as the command
	// that does it, not as a script.
	setElevated(t, false)
	c, out = lifecycleCmd()
	assertSecurityBlock(t, runPrivileged(c, []brokerStep{{what: "wait", do: func(context.Context, io.Writer) error { return nil }}}))
	want := "  sudo x\n"
	if runtime.GOOS == "windows" {
		want = "  x\n" // an administrator at an elevated prompt runs it without sudo
	}
	assert.Contains(t, out.String(), want)
}
