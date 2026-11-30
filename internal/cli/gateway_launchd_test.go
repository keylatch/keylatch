package cli

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/spf13/cobra"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keylatch/keylatch/internal/exitcode"
)

func TestGatewayInstall_IsMacOnly(t *testing.T) {
	if runtime.GOOS == "darwin" {
		t.Skip("the unsupported-platform answers are for the other systems")
	}
	cdIsolate(t)

	res := cdExec(t, newGatewayInstallCmd(), nil)
	require.NoError(t, res.e)
	assert.Contains(t, res.out, "gateway install is not supported on this platform")

	res = cdExec(t, newGatewayInstallCmd(), nil, "--listen", "127.0.0.1:7878")
	require.Error(t, res.e)
	assert.Contains(t, res.e.Error(), "the LaunchAgent is macOS only")
	assert.Equal(t, exitcode.UserError, caExitCode(res.e), "a usage error")
}

func TestGatewayServiceFlags_UsedOnlyWhenASettingIsGiven(t *testing.T) {
	for _, tc := range []struct {
		args []string
		want bool
	}{
		{nil, false},
		{[]string{"--listen", "127.0.0.1:7878"}, true},
		{[]string{"--allow-source", "10.0.0.0/8"}, true},
		{[]string{"--allow-any-source"}, true},
		{[]string{"--github-mint", "gh"}, true},
		{[]string{"--backend-credential", "a=OP_SERVICE_ACCOUNT_TOKEN"}, true},
		{[]string{"--binary", "/usr/bin/keylatch"}, true},
	} {
		c := &cobra.Command{Use: "install"}
		var g gatewayServiceFlags
		g.bind(c)
		require.NoError(t, c.ParseFlags(tc.args), "%v", tc.args)
		assert.Equal(t, tc.want, g.used(c), "%v", tc.args)
	}
}

func TestGatewayLaunchdSpec_RefusesWhatTheAgentFileCannotCarry(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("unit paths are POSIX paths")
	}
	home := t.TempDir()
	dir := filepath.Join(home, "with space")
	require.NoError(t, os.MkdirAll(dir, 0o755))
	spaced := filepath.Join(dir, "keylatch")
	require.NoError(t, os.WriteFile(spaced, []byte("#!/bin/sh\n"), 0o755)) //nolint:gosec // test fixture

	_, err := (&gatewayServiceFlags{binary: filepath.Join(home, "absent")}).launchdSpec(home)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "resolve keylatch binary")

	_, err = (&gatewayServiceFlags{binary: spaced}).launchdSpec(home)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "unsafe in a unit file")

	ok := filepath.Join(home, "a&b")
	require.NoError(t, os.MkdirAll(ok, 0o755))
	bin := filepath.Join(ok, "keylatch")
	require.NoError(t, os.WriteFile(bin, []byte("#!/bin/sh\n"), 0o755)) //nolint:gosec // test fixture
	bin, err = filepath.EvalSymlinks(bin)
	require.NoError(t, err)

	_, err = (&gatewayServiceFlags{binary: bin, backendCred: []string{"not-a-pair"}}).launchdSpec(home)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "--backend-credential")

	spec, err := (&gatewayServiceFlags{binary: bin}).launchdSpec(home)
	require.NoError(t, err)
	assert.Equal(t, []string{"gateway", "up"}, spec.Args)
	plist := spec.render()
	assert.Contains(t, plist, "<string>"+strings.ReplaceAll(bin, "&", "&amp;")+"</string>", "the path is XML-escaped")
	assert.Contains(t, plist, filepath.Join(home, "Library", "Logs", "keylatch-gateway.log"))
}
