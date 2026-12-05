//go:build unix

package cli

import (
	"context"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keylatch/keylatch/internal/config"
	"github.com/keylatch/keylatch/internal/exitcode"
	"github.com/keylatch/keylatch/internal/oskeystore/oskeystoretest"
	"github.com/keylatch/keylatch/internal/paths"
	"github.com/keylatch/keylatch/internal/presence/presencetest"
)

// configureGateway writes the gateway.service settings the operator config
// would hold after `gateway apply`, in a fresh operator home.
func configureGateway(t *testing.T, st gatewaySettings) {
	t.Helper()
	home := t.TempDir()
	prevHome := operatorHome
	operatorHome = func() (string, error) { return home, nil }
	t.Cleanup(func() { operatorHome = prevHome })
	cfg, path, err := operatorConfigForEdit()
	require.NoError(t, err)
	require.NoError(t, storeGatewaySettings(&cfg, st))
	require.NoError(t, config.Save(path, cfg))
}

const (
	gatewayUpHelperEnv     = "KEYLATCH_TEST_GATEWAY_UP_HELPER"
	gatewayUpHomeEnv       = "KEYLATCH_TEST_GATEWAY_UP_OPERATOR_HOME"
	gatewayUpReportEnvEnv  = "KEYLATCH_TEST_GATEWAY_UP_REPORT_ENV"
	gatewayUpReportFileEnv = "KEYLATCH_TEST_GATEWAY_UP_REPORT_FILE"
)

// TestGatewayUpHelperProcess is the child half of the gateway up tests. It
// only runs when re-executed by startGatewayUp; the interrupt is delivered to
// this child, never to the test binary that drives it.
func TestGatewayUpHelperProcess(t *testing.T) {
	argv := os.Getenv(gatewayUpHelperEnv)
	if argv == "" {
		t.Skip("helper process only")
	}
	if h := os.Getenv(gatewayUpHomeEnv); h != "" {
		operatorHome = func() (string, error) { return h, nil }
	}
	// Reports the value of an environment variable once `up` has exported it.
	if name, file := os.Getenv(gatewayUpReportEnvEnv), os.Getenv(gatewayUpReportFileEnv); name != "" && file != "" {
		go func() {
			for os.Getenv(name) == "" {
				time.Sleep(5 * time.Millisecond)
			}
			_ = os.WriteFile(file, []byte(os.Getenv(name)), 0o600)
		}()
	}
	root := NewRootCommand()
	root.SetOut(os.Stdout)
	root.SetErr(os.Stderr)
	root.SetArgs(strings.Split(argv, "\x1f"))
	if err := root.ExecuteContext(context.Background()); err != nil {
		t.Fatalf("gateway up returned %v", err)
	}
}

type runningGateway struct {
	out, errOut *caSyncBuffer
	done        chan error
	port        string
	cmd         *exec.Cmd
}

// startGatewayUp runs `gateway up` in a re-executed copy of the test binary on
// a free loopback port and waits until it listens.
func startGatewayUp(t *testing.T, args ...string) *runningGateway {
	t.Helper()
	_, port, err := net.SplitHostPort(freeLoopbackAddr(t))
	require.NoError(t, err)
	g := &runningGateway{out: &caSyncBuffer{}, errOut: &caSyncBuffer{}, done: make(chan error, 1), port: port}
	argv := strings.Join(append([]string{"gateway", "up", "--port", port}, args...), "\x1f")
	cmd := exec.Command(os.Args[0], "-test.run=^TestGatewayUpHelperProcess$")
	cmd.Env = append(os.Environ(), gatewayUpHelperEnv+"="+argv)
	if home, err := operatorHome(); err == nil {
		cmd.Env = append(cmd.Env, gatewayUpHomeEnv+"="+home)
	}
	cmd.Stdout = g.out
	cmd.Stderr = g.errOut
	require.NoError(t, cmd.Start())
	g.cmd = cmd
	t.Cleanup(func() { _ = cmd.Process.Kill() })
	go func() { g.done <- cmd.Wait() }()
	caWaitFor(t, func() bool {
		select {
		case err := <-g.done:
			g.done <- err
			return true
		default:
		}
		return strings.Contains(g.out.String(), "gateway: listening on")
	}, "the gateway to say it listens")
	select {
	case err := <-g.done:
		g.done <- err
		return g
	default:
	}
	// The line is printed before the server accepts; wait until the address
	// it names does.
	addr := "127.0.0.1:" + g.port
	if _, rest, ok := strings.Cut(g.out.String(), "gateway: listening on "); ok {
		if f := strings.Fields(rest); len(f) > 0 {
			addr = f[0]
		}
	}
	caWaitFor(t, func() bool {
		conn, err := net.DialTimeout("tcp", addr, 200*time.Millisecond)
		if err != nil {
			return false
		}
		_ = conn.Close()
		return true
	}, "the gateway to accept connections")
	return g
}

// stop interrupts the gateway process the way a terminal does and returns how
// it exited: nil when `up` returned without error.
func (g *runningGateway) stop(t *testing.T) error {
	t.Helper()
	require.NoError(t, g.cmd.Process.Signal(syscall.SIGINT))
	select {
	case err := <-g.done:
		return err
	case <-time.After(15 * time.Second):
		t.Fatal("gateway up did not stop after SIGINT")
		return nil
	}
}

func TestGatewayUp_ServesUntilInterruptedAndCleansUpItsPIDFile(t *testing.T) {
	cbGatewayInit(t)
	g := startGatewayUp(t, "--budget-per-hour", "5", "--budget-per-day", "50")

	pidPath := paths.GatewayPID(os.Getenv)
	data, err := os.ReadFile(pidPath)
	require.NoError(t, err)
	assert.Equal(t, strconv.Itoa(g.cmd.Process.Pid), strings.TrimSpace(string(data)))
	assert.Contains(t, g.out.String(), "gateway: listening on 127.0.0.1:"+g.port)

	resp, err := http.Get("http://127.0.0.1:" + g.port + "/info")
	require.NoError(t, err)
	resp.Body.Close()
	assert.Equal(t, http.StatusUnauthorized, resp.StatusCode, "a caller without a gateway token is refused")

	require.NoError(t, g.stop(t))
	_, err = os.Stat(pidPath)
	assert.True(t, os.IsNotExist(err), "the PID file outlived the gateway")
}

func TestGatewayUp_LLMSessionNeverGetsAnExposedBind(t *testing.T) {
	cbGatewayInit(t)
	t.Setenv("CLAUDECODE", "1")
	t.Setenv("KEYLATCH_GATEWAY_LISTEN", "0.0.0.0:7001")
	g := startGatewayUp(t, "--unsafe-bind-all")

	assert.Contains(t, g.errOut.String(), "LLM session detected — --unsafe-bind-all ignored")
	assert.Contains(t, g.errOut.String(), "LLM session detected — the listen address (operator config or KEYLATCH_GATEWAY_LISTEN) ignored")
	assert.Contains(t, g.out.String(), "gateway: listening on 127.0.0.1:"+g.port)
	require.NoError(t, g.stop(t))
}

func TestGatewayUp_LLMSessionIgnoresTheConfiguredListen(t *testing.T) {
	cbGatewayInit(t)
	t.Setenv("CLAUDECODE", "1")
	configureGateway(t, gatewaySettings{Listen: "10.0.2.2:7001", AllowSource: []string{"10.0.2.0/24"}})
	g := startGatewayUp(t)

	assert.Contains(t, g.errOut.String(), "LLM session detected — the listen address (operator config or KEYLATCH_GATEWAY_LISTEN) ignored")
	assert.Contains(t, g.out.String(), "gateway: listening on 127.0.0.1:"+g.port)
	require.NoError(t, g.stop(t))
}

func TestGatewayUp_ListenComesFromTheEnvironmentOutsideAnLLMSession(t *testing.T) {
	cbGatewayInit(t)
	t.Setenv("CLAUDECODE", "")
	addr := freeLoopbackAddr(t)
	t.Setenv("KEYLATCH_GATEWAY_LISTEN", addr)
	t.Setenv("KEYLATCH_GATEWAY_ALLOW_SOURCE", "127.0.0.0/8, ::1/128")
	g := startGatewayUp(t)

	assert.Contains(t, g.out.String(), "gateway: listening on "+addr)
	require.NoError(t, g.stop(t))
}

// A listener on a non-loopback address is refused whichever way the address
// was chosen, unless the callers are limited by a source allowlist.
func TestGatewayUp_NonLoopbackBindWithoutAnAllowlistIsRefused(t *testing.T) {
	cbGatewayInit(t)
	t.Setenv("CLAUDECODE", "")

	_, port, err := net.SplitHostPort(freeLoopbackAddr(t))
	require.NoError(t, err)
	_, _, err = cbRun(t, "gateway", "up", "--port", port, "--unsafe-bind-all")
	require.Error(t, err, "--unsafe-bind-all alone")
	assert.Contains(t, err.Error(), "source allowlist")

	t.Setenv("KEYLATCH_GATEWAY_LISTEN", "0.0.0.0:"+port)
	_, _, err = cbRun(t, "gateway", "up", "--port", port)
	require.Error(t, err, "the listen address from the environment")
	assert.Contains(t, err.Error(), "source allowlist")
}

func TestGatewayUp_RemovedSettingFlagsAreRefused(t *testing.T) {
	cbGatewayInit(t)
	for _, args := range [][]string{{"--listen", "127.0.0.1:7878"}, {"--allow-source", "10.0.0.0/8"}, {"--allow-any-source"}, {"--github-mint", "gh-app"}} {
		_, _, err := cbRun(t, append([]string{"gateway", "up"}, args...)...)
		require.Error(t, err, args)
		assert.Contains(t, err.Error(), "unknown flag", args)
	}
}

func TestGatewayUp_NoAuditWithPresenceServesAndSaysSo(t *testing.T) {
	cbGatewayInit(t)
	presencetest.Approve(t)
	g := startGatewayUp(t, "--no-audit")
	assert.Contains(t, g.errOut.String(), "audit log disabled for this run; credential reads are not recorded")
	require.NoError(t, g.stop(t))
}

func TestGatewayUp_GitHubMintNeedsTheAuditLog(t *testing.T) {
	cbGatewayInit(t)
	presencetest.Approve(t)
	configureGateway(t, gatewaySettings{GitHubMint: "gh-app"})
	_, port, err := net.SplitHostPort(freeLoopbackAddr(t))
	require.NoError(t, err)
	_, _, err = cbRun(t, "gateway", "up", "--port", port, "--no-audit")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "github_mint needs the audit log")
}

func TestGatewayUp_BackendCredentialFlagErrors(t *testing.T) {
	cbGatewayInit(t)
	t.Setenv("CREDENTIALS_DIRECTORY", "")
	_, port, err := net.SplitHostPort(freeLoopbackAddr(t))
	require.NoError(t, err)

	_, _, err = cbRun(t, "gateway", "up", "--port", port, "--backend-credential", "no-equals-sign")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "use <cred-name>=<ENV_VAR>")
	assert.Equal(t, exitcode.UserError, caExitCode(err))

	// Without CREDENTIALS_DIRECTORY, macOS reads the login Keychain instead;
	// an empty fake store keeps the real one out of it.
	withKeystore(t, oskeystoretest.NewFake())
	want := "CREDENTIALS_DIRECTORY is not set"
	if runtime.GOOS == "darwin" {
		want = "no keychain item for backend credential tok"
	}

	_, _, err = cbRun(t, "gateway", "up", "--port", port, "--backend-credential", "tok=OP_SERVICE_ACCOUNT_TOKEN")
	require.Error(t, err)
	assert.Contains(t, err.Error(), want)
	assert.Equal(t, exitcode.BackendUnavailable, caExitCode(err))
}

func TestGatewayUp_UnreadableOperatorConfigFallsBackToLoopback(t *testing.T) {
	cbGatewayInit(t)
	// The operator config is read from the operator's home (the password
	// database), not $HOME; point it at a home whose config is broken.
	home := t.TempDir()
	prevHome := operatorHome
	operatorHome = func() (string, error) { return home, nil }
	t.Cleanup(func() { operatorHome = prevHome })
	cfgPath := paths.DefaultConfig(home)
	require.NoError(t, os.MkdirAll(filepath.Dir(cfgPath), 0o700))
	require.NoError(t, os.WriteFile(cfgPath, []byte("{broken"), 0o600))
	g := startGatewayUp(t)
	assert.Contains(t, g.errOut.String(), "gateway: the operator config is not used:")
	assert.Contains(t, g.out.String(), "gateway: listening on 127.0.0.1:"+g.port)
	require.NoError(t, g.stop(t))
}

// detachedGateway runs `gateway up --detach` with the test binary standing in
// for keylatch and returns what the child was started with.
func detachedGateway(t *testing.T, extra ...string) (out string, childArgs string, err error) {
	t.Helper()
	cbGatewayInit(t)
	// A binary under the temp dir looks like a `go run` artifact, which --detach refuses.
	t.Setenv("TMPDIR", t.TempDir())
	logPath := filepath.Join(t.TempDir(), "child.log")
	t.Setenv(cbFakeModeEnv, "ok")
	t.Setenv(cbFakeLogEnv, logPath)
	out, _, err = cbRun(t, append([]string{"gateway", "up", "--detach"}, extra...)...)
	data, _ := os.ReadFile(logPath)
	return out, string(data), err
}

func TestGatewayUpDetach_StartsTheChildWithItsFlagsAndReportsItsPID(t *testing.T) {
	if _, err := exec.LookPath("true"); err != nil {
		t.Skip("needs a POSIX userland")
	}
	out, childArgs, err := detachedGateway(t,
		"--port", "7911", "--unsafe-bind-all", "--budget-per-hour", "3", "--budget-per-day", "9",
		"--backend-credential", "tok=OP_SERVICE_ACCOUNT_TOKEN",
		"--proxy-listen", "127.0.0.1:7913=gh-app")
	require.NoError(t, err)
	assert.Contains(t, out, "gateway: started in background (pid: 4242)")
	for _, want := range []string{"gateway up", "--port=7911", "--unsafe-bind-all", "--budget-per-hour=3",
		"--budget-per-day=9", "--backend-credential=tok=OP_SERVICE_ACCOUNT_TOKEN",
		"--proxy-listen=127.0.0.1:7913=gh-app"} {
		assert.Contains(t, childArgs, want)
	}
	assert.NotContains(t, childArgs, "--detach", "the child must run in the foreground of its own session")
	for _, removed := range []string{"--listen", "--allow-source", "--github-mint"} {
		assert.NotContains(t, childArgs, removed, "the child reads its settings from the operator config")
	}
}

func TestGatewayDown_RefusesAPIDItCannotVerify(t *testing.T) {
	cfgDir := cbIsolate(t)
	named := filepath.Join(t.TempDir(), "unrelated-tool")
	exe, err := os.Executable()
	require.NoError(t, err)
	require.NoError(t, os.Symlink(exe, named))
	child := exec.Command(named)
	child.Env = append(os.Environ(), cbFakeModeEnv+"=sleep")
	require.NoError(t, child.Start())
	waited := make(chan error, 1)
	go func() { waited <- child.Wait() }()
	t.Cleanup(func() { _ = child.Process.Kill(); <-waited })

	gwDir := filepath.Join(cfgDir, "gateway")
	require.NoError(t, os.MkdirAll(gwDir, 0o700))
	pidPath := filepath.Join(gwDir, "gateway.pid")
	require.NoError(t, os.WriteFile(pidPath, []byte(strconv.Itoa(child.Process.Pid)), 0o600))

	// Without ps there is no evidence either way.
	t.Setenv("PATH", t.TempDir())
	_, _, err = cbRun(t, "gateway", "down")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "refusing to signal it on inconclusive evidence")
	assert.NoError(t, child.Process.Signal(syscall.Signal(0)), "the process was left alone")
	_, statErr := os.Stat(pidPath)
	assert.NoError(t, statErr, "the PID file stays")

	out, _, err := cbRun(t, "gateway", "down", "--force")
	require.NoError(t, err)
	assert.Contains(t, out, "proceeding anyway because --force was given")
	select {
	case <-waited:
		waited <- nil
	case <-time.After(10 * time.Second):
		t.Fatal("the forced signal never arrived")
	}
}

func TestGatewayDown_DoesNotSignalAProcessThatIsNotKeylatch(t *testing.T) {
	if _, err := exec.LookPath("ps"); err != nil {
		t.Skip("process identity needs ps")
	}
	cfgDir := cbIsolate(t)
	named := filepath.Join(t.TempDir(), "unrelated-tool")
	exe, err := os.Executable()
	require.NoError(t, err)
	require.NoError(t, os.Symlink(exe, named))
	child := exec.Command(named)
	child.Env = append(os.Environ(), cbFakeModeEnv+"=sleep")
	require.NoError(t, child.Start())
	waited := make(chan error, 1)
	go func() { waited <- child.Wait() }()
	t.Cleanup(func() { _ = child.Process.Kill(); <-waited })

	gwDir := filepath.Join(cfgDir, "gateway")
	require.NoError(t, os.MkdirAll(gwDir, 0o700))
	pidPath := filepath.Join(gwDir, "gateway.pid")
	require.NoError(t, os.WriteFile(pidPath, []byte(strconv.Itoa(child.Process.Pid)), 0o600))

	_, errOut, err := cbRun(t, "gateway", "down")
	require.NoError(t, err)
	assert.Contains(t, errOut, "does not look like a keylatch process")
	_, statErr := os.Stat(pidPath)
	assert.True(t, os.IsNotExist(statErr), "the stale PID file is removed")
	assert.NoError(t, child.Process.Signal(syscall.Signal(0)), "the unrelated process was not signalled")
}

func TestGatewayUp_ForceRecoversAStalePIDFile(t *testing.T) {
	if _, err := exec.LookPath("ps"); err != nil {
		t.Skip("process identity needs ps")
	}
	cfgDir := cbGatewayInit(t)
	named := filepath.Join(t.TempDir(), "unrelated-tool")
	exe, err := os.Executable()
	require.NoError(t, err)
	require.NoError(t, os.Symlink(exe, named))
	child := exec.Command(named)
	child.Env = append(os.Environ(), cbFakeModeEnv+"=sleep")
	require.NoError(t, child.Start())
	waited := make(chan error, 1)
	go func() { waited <- child.Wait() }()
	t.Cleanup(func() { _ = child.Process.Kill(); <-waited })
	pidPath := filepath.Join(cfgDir, "gateway", "gateway.pid")
	require.NoError(t, os.WriteFile(pidPath, []byte(strconv.Itoa(child.Process.Pid)), 0o600))

	g := startGatewayUp(t, "--force")
	assert.Contains(t, g.out.String(), "gateway: stale PID file recovered")
	assert.Contains(t, g.out.String(), "does not look like a keylatch process")
	data, err := os.ReadFile(pidPath)
	require.NoError(t, err)
	assert.Equal(t, strconv.Itoa(g.cmd.Process.Pid), strings.TrimSpace(string(data)), "the new gateway owns the PID file")
	assert.NoError(t, child.Process.Signal(syscall.Signal(0)), "the unrelated process was left alone")
	require.NoError(t, g.stop(t))
}

func TestGatewayUp_ReportsTheBackendCredentialsItExported(t *testing.T) {
	cbGatewayInit(t)
	t.Setenv("BW_SESSION", "")
	credDir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(credDir, "tok"), []byte("session-value\n"), 0o600))
	t.Setenv("CREDENTIALS_DIRECTORY", credDir)

	reportFile := filepath.Join(t.TempDir(), "bw_session")
	t.Setenv(gatewayUpReportEnvEnv, "BW_SESSION")
	t.Setenv(gatewayUpReportFileEnv, reportFile)

	g := startGatewayUp(t, "--backend-credential", "tok=BW_SESSION")
	assert.Contains(t, g.errOut.String(), "gateway: backend credential tok: BW_SESSION is present (no live check for this backend)")
	assert.NotContains(t, g.errOut.String()+g.out.String(), "session-value", "the value is never printed")
	caWaitFor(t, func() bool { b, err := os.ReadFile(reportFile); return err == nil && len(b) > 0 }, "the gateway to report BW_SESSION")
	exported, err := os.ReadFile(reportFile)
	require.NoError(t, err)
	assert.Equal(t, "session-value", string(exported))
	require.NoError(t, g.stop(t))
}

func TestGatewayUp_RefusesConnectionsThatCannotMint(t *testing.T) {
	cbGatewayInit(t)
	_, port, err := net.SplitHostPort(freeLoopbackAddr(t))
	require.NoError(t, err)

	configureGateway(t, gatewaySettings{GitHubMint: "openai"})
	_, _, err = cbRun(t, "gateway", "up", "--port", port)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "is not a connection type that can mint")

	configureGateway(t, gatewaySettings{})
	_, proxyPort, err := net.SplitHostPort(freeLoopbackAddr(t))
	require.NoError(t, err)
	_, _, err = cbRun(t, "gateway", "up", "--port", port, "--proxy-listen", "127.0.0.1:"+proxyPort+"=openai")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "--proxy-listen connection")
	assert.Equal(t, exitcode.UserError, caExitCode(err))
}

func TestGatewayUp_PIDFileThatCannotBeWritten(t *testing.T) {
	cbGatewayInit(t)
	blocker := filepath.Join(t.TempDir(), "blocker")
	require.NoError(t, os.WriteFile(blocker, nil, 0o600))
	t.Setenv("KEYLATCH_GATEWAY_PID", filepath.Join(blocker, "gateway.pid"))
	_, port, err := net.SplitHostPort(freeLoopbackAddr(t))
	require.NoError(t, err)

	_, _, err = cbRun(t, "gateway", "up", "--port", port)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "gateway up: write PID")
}

func TestGatewayUpDetach_ChildThatWritesNoPIDStillReportsStarted(t *testing.T) {
	cbGatewayInit(t)
	t.Setenv("TMPDIR", t.TempDir())
	t.Setenv(cbFakeModeEnv, "no-pid")
	out, _, err := cbRun(t, "gateway", "up", "--detach")
	require.NoError(t, err)
	assert.Contains(t, out, "gateway: started in background\n")
	assert.NotContains(t, out, "pid:")
}

// editOperatorConfig loads the config setup wrote under cfgDir, applies edit
// and saves it both there and as the operator config of home. The two are
// one file on Linux; elsewhere the operator config sits in ~/.keylatch while
// the tests keep the user config under ~/.config/keylatch.
func editOperatorConfig(t *testing.T, cfgDir, home string, edit func(*config.Config)) {
	t.Helper()
	cfg, err := config.Load(filepath.Join(cfgDir, "config.json"))
	require.NoError(t, err)
	edit(&cfg)
	require.NoError(t, config.Save(filepath.Join(cfgDir, "config.json"), cfg))
	if op := paths.DefaultConfig(home); op != filepath.Join(cfgDir, "config.json") {
		require.NoError(t, config.Save(op, cfg))
	}
}

func TestGatewayUp_ServesTheProxyListenersOfTheOperatorConfig(t *testing.T) {
	cfgDir := cbGatewayInit(t)
	home := os.Getenv("HOME")
	prevHome := operatorHome
	operatorHome = func() (string, error) { return home, nil }
	t.Cleanup(func() { operatorHome = prevHome })

	proxyAddr := freeLoopbackAddr(t)
	// The operator config is the file setup wrote; add the proxy to it.
	proxied := proxyTestConfig([]string{"octo/a"}, nil)
	cp := proxied.Connections["github-app"]
	cp.Proxy.GitHub[0].Listen = proxyAddr
	editOperatorConfig(t, cfgDir, home, func(cfg *config.Config) {
		cfg.Connections = map[string]config.ConnectionPolicy{"github-app": cp}
	})

	g := startGatewayUp(t)
	select {
	case err := <-g.done:
		t.Fatalf("gateway up ended early: %v\nstdout: %s\nstderr: %s", err, g.out.String(), g.errOut.String())
	default:
	}
	waitListening(t, proxyAddr)
	assert.Contains(t, g.out.String(), "gateway: GitHub proxy for github-app listening on "+proxyAddr)
	assert.Contains(t, g.errOut.String(), "gateway: the GitHub proxy accepts")

	require.NoError(t, g.stop(t))
	conn, err := net.DialTimeout("tcp", proxyAddr, 200*time.Millisecond)
	if err == nil {
		_ = conn.Close()
		t.Fatal("the proxy listener outlived the gateway")
	}
}

func TestGatewayUp_ConfiguredMaxBodyRejectsLargerRequests(t *testing.T) {
	cfgDir := cbGatewayInit(t)
	cfgPath := filepath.Join(cfgDir, "config.json")
	cfg, err := config.Load(cfgPath)
	require.NoError(t, err)
	cfg.Gateway = &config.GatewayConfig{MaxBody: 64}
	require.NoError(t, config.Save(cfgPath, cfg))

	g := startGatewayUp(t)
	post := func(size int) int {
		resp, err := http.Post("http://127.0.0.1:"+g.port+"/api/openai/chat_completion", "application/json", strings.NewReader(strings.Repeat("a", size)))
		require.NoError(t, err)
		resp.Body.Close()
		return resp.StatusCode
	}
	assert.Equal(t, http.StatusRequestEntityTooLarge, post(200), "gateway.max_body reaches the gateway")
	assert.NotEqual(t, http.StatusRequestEntityTooLarge, post(10), "a body within the limit is not refused for its size")
	require.NoError(t, g.stop(t))
}

func TestGatewayUp_ListensWhereTheOperatorConfigSays(t *testing.T) {
	cfgDir := cbGatewayInit(t)
	home := os.Getenv("HOME")
	prevHome := operatorHome
	operatorHome = func() (string, error) { return home, nil }
	t.Cleanup(func() { operatorHome = prevHome })

	listen := freeLoopbackAddr(t)
	editOperatorConfig(t, cfgDir, home, func(cfg *config.Config) {
		cfg.Gateway = &config.GatewayConfig{Service: &config.GatewayServiceConfig{Listen: listen}}
	})

	g := startGatewayUp(t)
	assert.Contains(t, g.out.String(), "gateway: listening on "+listen, "the configured address wins over the --port default")
	waitListening(t, listen)
	require.NoError(t, g.stop(t))
}
