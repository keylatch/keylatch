package cli

import (
	"bytes"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/keylatch/keylatch/internal/backend"
	"github.com/keylatch/keylatch/internal/paths"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// fakeUserManager replaces the systemctl and loginctl seams and records calls.
type fakeUserManager struct {
	calls   [][]string
	outputs map[string]string
}

func installFakeUserManager(t *testing.T) *fakeUserManager {
	t.Helper()
	f := &fakeUserManager{outputs: map[string]string{}}
	origSystemctl, origLoginctl := systemctlRunFunc, loginctlRunFunc
	t.Cleanup(func() { systemctlRunFunc, loginctlRunFunc = origSystemctl, origLoginctl })
	systemctlRunFunc = func(args ...string) ([]byte, error) {
		f.calls = append(f.calls, append([]string{"systemctl"}, args...))
		return []byte(f.outputs[args[0]]), nil
	}
	loginctlRunFunc = func(args ...string) ([]byte, error) {
		f.calls = append(f.calls, append([]string{"loginctl"}, args...))
		return []byte(f.outputs["loginctl"]), nil
	}
	return f
}

func systemdTestEnv(t *testing.T) (home, binary string) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("systemd user units are Linux-only; Windows temp paths are not valid unit-file paths")
	}
	home = t.TempDir()
	t.Setenv("HOME", home)
	prevHome := operatorHome
	operatorHome = func() (string, error) { return home, nil }
	t.Cleanup(func() { operatorHome = prevHome })
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, "xdg"))
	t.Setenv("KEYLATCH_CONFIG_DIR", "")
	t.Setenv("KEYLATCH_GATEWAY_DIR", filepath.Join(home, "gw"))
	binary = filepath.Join(home, "keylatch")
	require.NoError(t, os.WriteFile(binary, []byte("#!/bin/sh\n"), 0o755)) //nolint:gosec // test fixture
	binary, err := filepath.EvalSymlinks(binary)
	require.NoError(t, err)
	return home, binary
}

func runSystemd(t *testing.T, args ...string) (string, error) {
	t.Helper()
	cmd := newGatewaySystemdCmd()
	var out bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetErr(&out)
	cmd.SetArgs(args)
	err := cmd.Execute()
	return out.String(), err
}

func TestGatewaySystemdPrint_KeepsSettingsOutOfTheUnit(t *testing.T) {
	_, binary := systemdTestEnv(t)
	installFakeUserManager(t)

	out, err := runSystemd(t, "print", "--binary", binary)
	require.NoError(t, err)

	assert.Contains(t, out, "ExecStart="+binary+" gateway up\n", "settings are not in ExecStart")
	assert.Contains(t, out, "LoadCredentialEncrypted=kek:")
	assert.Contains(t, out, "Environment=KEYLATCH_AGE_IDENTITY=%d/kek")
	assert.NotContains(t, out, "EnvironmentFile=")
	assert.NotContains(t, out, "0.0.0.0")
	assert.NotContains(t, out, "insecure")
}

func TestValidateGatewayListen(t *testing.T) {
	for _, ok := range []string{"192.168.122.1:7878", "127.0.0.1:7878", "[fd00::1]:7878"} {
		assert.NoError(t, validateGatewayListen(ok), ok)
	}
	for _, bad := range []string{"0.0.0.0:7878", "[::]:7878", ":7878", "localhost:7878", "bridge.local:7878", "192.168.122.1", "192.168.122.1:0"} {
		assert.Error(t, validateGatewayListen(bad), bad)
	}
}

func TestGatewaySystemdInstall_WritesUnitWithoutStarting(t *testing.T) {
	home, binary := systemdTestEnv(t)
	fake := installFakeUserManager(t)

	out, err := runSystemd(t, "install", "--binary", binary)
	require.NoError(t, err)

	unitPath := filepath.Join(home, "xdg", "systemd", "user", systemdUnitName)
	unit, err := os.ReadFile(unitPath)
	require.NoError(t, err)
	assert.Contains(t, string(unit), "ExecStart="+binary+" gateway up\n")
	assert.NoFileExists(t, filepath.Join(home, "gw", "systemd.env"))

	assert.NoFileExists(t, paths.DefaultConfig(home), "install does not touch the operator config")

	assert.Equal(t, [][]string{{"systemctl", "daemon-reload"}}, fake.calls)
	assert.Contains(t, out, "vault key credential missing")
	assert.Contains(t, out, "not started")
}

func TestGatewaySystemdInstall_NowEnablesUnit(t *testing.T) {
	_, binary := systemdTestEnv(t)
	fake := installFakeUserManager(t)

	_, err := runSystemd(t, "install", "--binary", binary, "--now")
	require.NoError(t, err)

	assert.Contains(t, fake.calls, []string{"systemctl", "enable", "--now", systemdUnitName})
}

func TestGatewaySystemdInstall_RefusesUnsafeBinaryPath(t *testing.T) {
	home, _ := systemdTestEnv(t)
	installFakeUserManager(t)
	spaced := filepath.Join(home, "with space")
	require.NoError(t, os.WriteFile(spaced, []byte("x"), 0o755)) //nolint:gosec // test fixture

	_, err := runSystemd(t, "install", "--binary", spaced)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "unsafe")
}

func TestGatewaySystemdUninstall_RemovesUnitKeepsKeyMaterial(t *testing.T) {
	home, binary := systemdTestEnv(t)
	fake := installFakeUserManager(t)
	_, err := runSystemd(t, "install", "--binary", binary)
	require.NoError(t, err)
	cred := filepath.Join(home, "gw", "kek.cred")
	require.NoError(t, os.MkdirAll(filepath.Dir(cred), 0o700))
	require.NoError(t, os.WriteFile(cred, []byte("sealed"), 0o600))
	fake.calls = nil

	out, err := runSystemd(t, "uninstall")
	require.NoError(t, err)

	_, statErr := os.Stat(filepath.Join(home, "xdg", "systemd", "user", systemdUnitName))
	assert.True(t, os.IsNotExist(statErr))
	assert.FileExists(t, cred)
	assert.Equal(t, [][]string{{"systemctl", "disable", "--now", systemdUnitName}, {"systemctl", "daemon-reload"}}, fake.calls)
	assert.Contains(t, out, "removed")

	fake.calls = nil
	out, err = runSystemd(t, "uninstall")
	require.NoError(t, err)
	assert.Contains(t, out, "not installed")
	assert.Empty(t, fake.calls)
}

func TestGatewaySystemdStatus_ReportsStateAndLinger(t *testing.T) {
	home, binary := systemdTestEnv(t)
	fake := installFakeUserManager(t)
	_, err := runSystemd(t, "install", "--binary", binary)
	require.NoError(t, err)
	fake.outputs["is-enabled"] = "enabled\n"
	fake.outputs["is-active"] = "active\n"
	fake.outputs["loginctl"] = "yes\n"
	require.NoError(t, os.MkdirAll(filepath.Join(home, "gw"), 0o700))
	require.NoError(t, os.WriteFile(filepath.Join(home, "gw", "kek.cred"), []byte("sealed"), 0o600))

	out, err := runSystemd(t, "status")
	require.NoError(t, err)

	for _, want := range []string{"enabled      enabled", "active       active", "linger       yes", "credential   present", "unit         present"} {
		assert.Contains(t, out, want)
	}
	assert.False(t, strings.Contains(out, "missing"))
}

func TestGatewaySystemdPrint_CarriesTheUnsupportedBackendOptIn(t *testing.T) {
	_, binary := systemdTestEnv(t)
	installFakeUserManager(t)

	t.Setenv(backend.AllowUnsupportedEnv, "gcp-sm,keychain")
	out, err := runSystemd(t, "print", "--binary", binary)
	require.NoError(t, err)
	assert.Contains(t, out, "Environment="+backend.AllowUnsupportedEnv+"=gcp-sm\n")

	t.Setenv(backend.AllowUnsupportedEnv, "")
	out, err = runSystemd(t, "print", "--binary", binary)
	require.NoError(t, err)
	assert.NotContains(t, out, backend.AllowUnsupportedEnv)
}
