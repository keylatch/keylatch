package cli

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keylatch/keylatch/internal/exitcode"
)

func TestGatewayUpService_InstallsAndStartsTheUserUnit(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("the service is a systemd user unit")
	}
	home, _ := systemdTestEnv(t)
	fake := installFakeUserManager(t)

	res := cdExec(t, NewRootCommand(), nil, "gateway", "up", "--service")
	require.NoError(t, res.e)
	unitPath := filepath.Join(home, "xdg", "systemd", "user", systemdUnitName)
	assert.Contains(t, res.out, "wrote "+unitPath)
	assert.Contains(t, res.out, "enabled and started "+systemdUnitName)
	assert.Contains(t, res.out, "vault key credential missing", "the credential is the user's to provision")
	unit, err := os.ReadFile(unitPath)
	require.NoError(t, err)
	assert.Contains(t, string(unit), "gateway up")
	assert.Equal(t, [][]string{{"systemctl", "daemon-reload"}, {"systemctl", "enable", "--now", systemdUnitName}}, fake.calls)

	// The gateway itself was not started in this process.
	_, statErr := os.Stat(filepath.Join(home, "gw", "gateway.pid"))
	assert.True(t, os.IsNotExist(statErr))
}

func TestGatewayDownService_RemovesTheUserUnit(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("the service is a systemd user unit")
	}
	home, _ := systemdTestEnv(t)
	fake := installFakeUserManager(t)

	res := cdExec(t, NewRootCommand(), nil, "gateway", "down", "--service")
	require.NoError(t, res.e)
	assert.Contains(t, res.out, "not installed")
	assert.Empty(t, fake.calls)

	require.NoError(t, cdExec(t, NewRootCommand(), nil, "gateway", "up", "--service").e)
	fake.calls = nil
	res = cdExec(t, NewRootCommand(), nil, "gateway", "down", "--service")
	require.NoError(t, res.e)
	unitPath := filepath.Join(home, "xdg", "systemd", "user", systemdUnitName)
	assert.Contains(t, res.out, "removed "+unitPath)
	_, err := os.Stat(unitPath)
	assert.True(t, os.IsNotExist(err))
	assert.Equal(t, [][]string{{"systemctl", "disable", "--now", systemdUnitName}, {"systemctl", "daemon-reload"}}, fake.calls)
}

func TestGatewayServiceFlags_AreRefusedWhereThereIsNoUserUnit(t *testing.T) {
	if runtime.GOOS == "linux" {
		t.Skip("covered by the systemd tests")
	}
	cdIsolate(t)

	res := cdExec(t, NewRootCommand(), nil, "gateway", "down", "--service")
	require.Error(t, res.e)
	assert.Contains(t, res.e.Error(), "launchctl bootout")
	assert.Equal(t, exitcode.UserError, caExitCode(res.e))

	res = cdExec(t, NewRootCommand(), nil, "gateway", "status", "--check-backend")
	require.Error(t, res.e)
	assert.Contains(t, res.e.Error(), "works on Linux only")

	if runtime.GOOS == "windows" {
		res = cdExec(t, NewRootCommand(), nil, "gateway", "up", "--service")
		require.Error(t, res.e)
		assert.Contains(t, res.e.Error(), "Linux (systemd) and macOS (launchd) only")
	}
}

func TestGatewayStatusCheckBackend_ReportsTheUnitState(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("--check-backend inspects the systemd user unit")
	}
	systemdTestEnv(t)
	fake := installFakeUserManager(t)
	fake.outputs["is-enabled"] = "disabled"
	fake.outputs["is-active"] = "inactive"
	fake.outputs["loginctl"] = "yes"

	res := cdExec(t, NewRootCommand(), nil, "gateway", "status", "--check-backend")
	require.NoError(t, res.e)
	assert.Contains(t, res.out, "gateway: stopped (pid: n/a)")
	assert.Regexp(t, `unit\s+missing \(`, res.out)
	assert.Regexp(t, `enabled\s+disabled`, res.out)
	assert.Regexp(t, `active\s+inactive`, res.out)
	assert.Regexp(t, `linger\s+yes \(must be yes`, res.out)
	assert.True(t, strings.Contains(res.out, "credential"), res.out)
}
