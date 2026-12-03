package cli

import (
	"bytes"
	"context"
	"os"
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
	flat := func(cmds [][]string) string {
		var lines []string
		for _, c := range cmds {
			lines = append(lines, strings.Join(c, " "))
		}
		return strings.Join(lines, "\n")
	}
	switch runtime.GOOS {
	case "linux":
		assert.Contains(t, flat(restart), "systemctl restart keylatchd.service")
		assert.Contains(t, flat(restart), "systemctl try-restart keylatch-sandbox.service")
		assert.Contains(t, flat(remove), "systemctl disable --now keylatchd.socket keylatchd.service keylatch-sandbox.socket keylatch-sandbox.service")
		assert.Contains(t, flat(remove), "systemctl daemon-reload")
	case "darwin":
		assert.Contains(t, flat(restart), "launchctl kickstart -k system/dev.keylatch.broker")
		assert.Contains(t, flat(restart), "grep -q 'state = running'")
		assert.Contains(t, flat(restart), "launchctl kickstart -k system/dev.keylatch.sandbox")
		assert.Contains(t, flat(remove), "launchctl bootout system/dev.keylatch.sandbox")
		assert.Contains(t, flat(remove), "rm /Library/LaunchDaemons/dev.keylatch.sandbox.plist")
	case "windows":
		assert.Contains(t, flat(restart), "Restart-Service keylatch")
		assert.Contains(t, flat(remove), "sc.exe stop")
		assert.Contains(t, flat(remove), "sc.exe delete")
	}
}

func TestRunPrivilegedPrintsTheStepsWhenNotElevated(t *testing.T) {
	setElevated(t, false)
	c, out := lifecycleCmd()
	err := runPrivileged(c, [][]string{{"first-step", "--now"}, {"second-step"}})
	assertSecurityBlock(t, err)
	assert.Contains(t, out.String(), "  first-step --now\n")
	assert.Contains(t, out.String(), "  second-step\n")
	assert.NotContains(t, out.String(), "+ ", "nothing is run")
}

func TestRunPrivilegedRunsEachStepAndStopsAtTheFirstFailure(t *testing.T) {
	setElevated(t, true)
	self, err := os.Executable()
	require.NoError(t, err)

	c, out := lifecycleCmd()
	require.NoError(t, runPrivileged(c, [][]string{{self, "-test.run=^$"}}))
	assert.Contains(t, out.String(), "+ "+self+" -test.run=^$")

	c, out = lifecycleCmd()
	err = runPrivileged(c, [][]string{{"keylatch-no-such-program"}, {self, "-test.run=^$"}})
	require.Error(t, err)
	assert.Equal(t, exitcode.OperationFailed, caExitCode(err))
	assert.Contains(t, err.Error(), "keylatch-no-such-program")
	assert.Equal(t, 1, strings.Count(out.String(), "+ "), "the step after a failure does not run")
}
