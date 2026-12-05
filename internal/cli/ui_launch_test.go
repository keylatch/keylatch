package cli

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/keylatch/keylatch/internal/exitcode"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// cbFakeBrowser puts an "open"/"xdg-open" stub first on PATH that records the
// URL it was asked to open.
func cbFakeBrowser(t *testing.T) string {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("shell-script browser stub is POSIX-only")
	}
	binDir := t.TempDir()
	marker := filepath.Join(t.TempDir(), "opened")
	script := fmt.Sprintf("#!/bin/sh\nprintf '%%s' \"$1\" > %q\n", marker)
	for _, name := range []string{"open", "xdg-open"} {
		require.NoError(t, os.WriteFile(filepath.Join(binDir, name), []byte(script), 0o700))
	}
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))
	return marker
}

// cbStdoutTTY makes the ui command treat stdout as a terminal or not.
func cbStdoutTTY(t *testing.T, tty bool) {
	t.Helper()
	old := stdoutIsTTY
	stdoutIsTTY = func() bool { return tty }
	t.Cleanup(func() { stdoutIsTTY = old })
}

func TestUI_InvalidScope(t *testing.T) {
	cbIsolate(t)
	_, _, err := cbRun(t, "ui", "--scope", "root")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "ui: --scope")
}

func TestUI_PrintsBootstrapURLAndFailsOnBusyPort(t *testing.T) {
	cbIsolate(t)
	cbStdoutTTY(t, true)
	port := cbBusyPort(t)

	out, _, err := cbRun(t, "ui", "--no-open", "--demo", "--port", strconv.Itoa(port))
	require.Error(t, err)
	assert.Contains(t, err.Error(), "listen on")
	assert.Contains(t, out, "open this URL in your browser")
	assert.Contains(t, out, fmt.Sprintf("http://127.0.0.1:%d/", port))
	assert.Contains(t, out, "demo mode")
	assert.Contains(t, out, fmt.Sprintf("listening on 127.0.0.1:%d", port))
	assert.NotContains(t, out, "LLM session")
}

func TestUI_LLMSessionLocksScopeAndBind(t *testing.T) {
	cbIsolate(t)
	t.Setenv("CLAUDECODE", "1")
	t.Setenv("KEYLATCH_UI_LISTEN", "0.0.0.0:9")
	cbStdoutTTY(t, true)
	port := cbBusyPort(t)

	out, stderr, err := cbRun(t, "ui", "--no-open", "--scope", "admin", "--unsafe-bind-all",
		"--listen", "0.0.0.0:1", "--port", strconv.Itoa(port))
	require.Error(t, err)
	assert.Contains(t, stderr, "scope locked to status-only")
	assert.Contains(t, stderr, "--unsafe-bind-all ignored")
	assert.Contains(t, stderr, "--listen/KEYLATCH_UI_LISTEN ignored")
	assert.Contains(t, out, "scope=status-only (LLM session)")
	assert.Contains(t, out, fmt.Sprintf("listening on 127.0.0.1:%d", port))
}

func TestUI_OpensBrowserWithBootstrapURL(t *testing.T) {
	cbIsolate(t)
	cbStdoutTTY(t, false)
	marker := cbFakeBrowser(t)
	port := cbBusyPort(t)

	out, _, err := cbRun(t, "ui", "--port", strconv.Itoa(port))
	require.Error(t, err)
	require.True(t, cbWaitFor(t, 5*time.Second, func() bool {
		data, readErr := os.ReadFile(marker)
		return readErr == nil && len(data) > 0
	}), "browser stub was not invoked")
	opened, err := os.ReadFile(marker)
	require.NoError(t, err)
	assert.True(t, strings.HasPrefix(string(opened), fmt.Sprintf("http://127.0.0.1:%d/", port)))
	assert.NotContains(t, out, string(opened), "without a terminal the one-time URL goes only to the browser opener")
	assert.Contains(t, out, "goes only to the browser opener")
}

func TestUI_NoOpenWithoutTerminalIsRefused(t *testing.T) {
	cbIsolate(t)
	cbStdoutTTY(t, false)
	port := cbBusyPort(t)

	out, _, err := cbRun(t, "ui", "--no-open", "--port", strconv.Itoa(port))
	require.Error(t, err)
	assert.Contains(t, err.Error(), "--no-open needs a terminal")
	assert.NotContains(t, out, "__bootstrap")
}

func TestOpenBrowser_NoLauncherAvailable(t *testing.T) {
	t.Setenv("PATH", t.TempDir())
	assert.NoError(t, openBrowser("http://127.0.0.1:1/"), "openBrowser is best-effort and never fails")
}

func TestUI_NonLoopbackListenNeedsInsecureListen(t *testing.T) {
	cbIsolate(t)
	cbStdoutTTY(t, true)
	// Hold the port on every interface: a port held only on 127.0.0.1 can
	// still be bound on 0.0.0.0 on Windows, and the server would then serve
	// until the test times out.
	ln, err := net.Listen("tcp", "0.0.0.0:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = ln.Close() })
	port := ln.Addr().(*net.TCPAddr).Port

	_, _, err = cbRun(t, "ui", "--no-open", "--listen", "0.0.0.0:"+strconv.Itoa(port))
	var cliErr *CLIError
	require.ErrorAs(t, err, &cliErr)
	assert.Equal(t, exitcode.UserError, cliErr.Code)
	assert.Contains(t, cliErr.Message, "--insecure-listen")

	_, _, err = cbRun(t, "ui", "--no-open", "--unsafe-bind-all", "--port", strconv.Itoa(port))
	require.ErrorAs(t, err, &cliErr)
	assert.Equal(t, exitcode.UserError, cliErr.Code)

	// With the flag the command gets past the check and fails only because the port is busy.
	_, _, err = cbRun(t, "ui", "--no-open", "--insecure-listen", "--listen", "0.0.0.0:"+strconv.Itoa(port))
	require.Error(t, err)
	assert.NotErrorAs(t, err, &cliErr)
}

func TestRequireInsecureListen(t *testing.T) {
	for _, bind := range []string{"127.0.0.1:7890", "localhost:7890", "[::1]:7890"} {
		assert.NoError(t, requireInsecureListen(bind, false), bind)
	}
	for _, bind := range []string{"0.0.0.0:7890", "192.168.1.5:7890", "ui.internal:7890", "[::]:7890"} {
		assert.Error(t, requireInsecureListen(bind, false), bind)
		assert.NoError(t, requireInsecureListen(bind, true), bind)
	}
}
