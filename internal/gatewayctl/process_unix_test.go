//go:build !windows

package gatewayctl_test

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/keylatch/keylatch/internal/gateway"
	"github.com/keylatch/keylatch/internal/gatewayctl"
	"github.com/keylatch/keylatch/internal/paths"
)

// runHelperGateway behaves like the gateway: it records its PID, answers
// /health on the configured address and leaves when told to terminate. In
// "fail" mode it prints an error and exits, as a gateway without a usable vault does.
func runHelperGateway() {
	if os.Getenv(helperEnv) == "sleep" {
		select {}
	}
	if os.Getenv(helperEnv) == "fail" {
		fmt.Fprintln(os.Stderr, "gateway up: the backend is locked")
		os.Exit(1)
	}
	ln, err := helperListener()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	pidPath := paths.GatewayPID(os.Getenv)
	if err := gateway.WritePID(pidPath, os.Getpid()); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/health", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })
	go func() { _ = http.Serve(ln, mux) }()
	mode := os.Getenv(helperEnv)
	if mode == "stubborn" {
		signal.Ignore(syscall.SIGTERM)
		select {}
	}
	term := make(chan os.Signal, 1)
	signal.Notify(term, syscall.SIGTERM)
	<-term
	if mode != "leaky" {
		_ = os.Remove(pidPath)
	}
}

// gatewayFDEnv names the descriptor of the socket a test holds for the helper
// gateway, which every helper it starts inherits.
const gatewayFDEnv = "GATEWAYCTL_HELPER_FD"

// helperListener is the socket the test holds for the helper gateway, or one it
// binds itself at the configured address when the test holds none.
func helperListener() (net.Listener, error) {
	fd, err := strconv.Atoi(os.Getenv(gatewayFDEnv))
	if err != nil {
		return net.Listen("tcp", os.Getenv("KEYLATCH_GATEWAY_LISTEN"))
	}
	f := os.NewFile(uintptr(fd), "gateway socket")
	defer func() { _ = f.Close() }()
	return net.FileListener(f)
}

// heldGatewayAddr listens on a free loopback port for the length of the test and
// returns its address. The socket stays open, so no other process can take the
// port between choosing it and the helper gateway serving it: the descriptor is
// left open across exec and named in gatewayFDEnv, and each helper the test
// starts accepts on it.
func heldGatewayAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	f, err := ln.(*net.TCPListener).File()
	_ = ln.Close()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.Close() })
	if _, err := unix.FcntlInt(f.Fd(), unix.F_SETFD, 0); err != nil {
		t.Fatal(err)
	}
	t.Setenv(gatewayFDEnv, strconv.Itoa(int(f.Fd())))
	return ln.Addr().String()
}

func useHelperGateway(t *testing.T, mode string) *gatewayctl.Service {
	t.Helper()
	dir := t.TempDir()
	t.Setenv("KEYLATCH_CONFIG_DIR", dir)
	t.Setenv("KEYLATCH_GATEWAY_LISTEN", heldGatewayAddr(t))
	t.Setenv(helperEnv, mode)
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	return gatewayctl.New(gatewayctl.Options{
		Env:        os.Getenv,
		SigningKey: fixedKey(t),
		Exe:        exe,
		Verify:     func(context.Context, int) (bool, bool) { return true, true },
	})
}

func TestStartLaunchesTheGatewayAndStopEndsIt(t *testing.T) {
	svc := useHelperGateway(t, "serve")

	st, err := svc.Start(context.Background())
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	if !st.Running || st.PID == 0 {
		t.Fatalf("Start status = %+v", st)
	}
	t.Cleanup(func() { _, _ = svc.Stop(context.Background()) })

	if _, err := svc.Start(context.Background()); !errors.Is(err, gatewayctl.ErrAlreadyRunning) {
		t.Errorf("a second Start error = %v, want ErrAlreadyRunning", err)
	}

	st, err = svc.Stop(context.Background())
	if err != nil {
		t.Fatalf("Stop: %v", err)
	}
	if st.Running {
		t.Errorf("Stop status = %+v", st)
	}
	if _, err := svc.Stop(context.Background()); err != nil {
		t.Errorf("stopping a stopped gateway must succeed: %v", err)
	}
}

func TestStartReportsWhyTheGatewayDidNotStart(t *testing.T) {
	svc := useHelperGateway(t, "fail")
	_, err := svc.Start(context.Background())
	if err == nil || !strings.Contains(err.Error(), "the backend is locked") {
		t.Fatalf("Start error = %v, want the gateway's own message", err)
	}
}

func TestStopLeavesAProcessItCannotConfirm(t *testing.T) {
	svc := useHelperGateway(t, "serve")
	if _, err := svc.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	pid, _ := gateway.IsRunning(paths.GatewayPID(os.Getenv))
	t.Cleanup(func() {
		if p, err := os.FindProcess(pid); err == nil {
			_ = p.Signal(syscall.SIGTERM)
		}
	})

	unverified := gatewayctl.New(gatewayctl.Options{
		Env:        os.Getenv,
		SigningKey: fixedKey(t),
		Verify:     func(context.Context, int) (bool, bool) { return false, false },
	})
	if _, err := unverified.Stop(context.Background()); !errors.Is(err, gatewayctl.ErrNotVerified) {
		t.Fatalf("Stop error = %v, want ErrNotVerified", err)
	}
	if _, running := gateway.IsRunning(paths.GatewayPID(os.Getenv)); !running {
		t.Error("a process that could not be confirmed must be left running")
	}

	foreign := gatewayctl.New(gatewayctl.Options{
		Env:        os.Getenv,
		SigningKey: fixedKey(t),
		Verify:     func(context.Context, int) (bool, bool) { return false, true },
	})
	if _, err := foreign.Stop(context.Background()); !errors.Is(err, gatewayctl.ErrNotVerified) {
		t.Fatalf("Stop of another program's PID error = %v, want ErrNotVerified", err)
	}
	if _, err := os.Stat(paths.GatewayPID(os.Getenv)); err != nil {
		t.Errorf("the PID file of a live process must stay: %v", err)
	}
	if p, err := os.FindProcess(pid); err != nil || p.Signal(syscall.Signal(0)) != nil {
		t.Error("a process that is not Keylatch must not be signalled")
	}
}

func TestStopRefusesItsOwnAndItsParentProcess(t *testing.T) {
	svc := useHelperGateway(t, "serve")
	for name, pid := range map[string]int{"itself": os.Getpid(), "its parent": os.Getppid()} {
		if err := os.MkdirAll(filepath.Dir(paths.GatewayPID(os.Getenv)), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(paths.GatewayPID(os.Getenv), []byte(strconv.Itoa(pid)+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := svc.Stop(context.Background()); !errors.Is(err, gatewayctl.ErrNotVerified) {
			t.Errorf("Stop with the PID of %s = %v, want ErrNotVerified", name, err)
		}
	}
}

func TestStopRemovesThePidFileOnlyOnceTheGatewayIsGone(t *testing.T) {
	svc := useHelperGateway(t, "leaky")
	if _, err := svc.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	st, err := svc.Stop(context.Background())
	if err != nil || st.Running {
		t.Fatalf("Stop = %+v, %v", st, err)
	}
	if _, err := os.Stat(paths.GatewayPID(os.Getenv)); !os.IsNotExist(err) {
		t.Errorf("the PID file of a stopped gateway must be removed, stat err = %v", err)
	}
}

func TestStopKeepsThePidFileWhenTheGatewayIgnoresTheSignal(t *testing.T) {
	t.Setenv(helperEnv, "stubborn")
	t.Setenv("KEYLATCH_CONFIG_DIR", t.TempDir())
	t.Setenv("KEYLATCH_GATEWAY_LISTEN", heldGatewayAddr(t))
	exe, _ := os.Executable()
	svc := gatewayctl.New(gatewayctl.Options{
		Env: os.Getenv, SigningKey: fixedKey(t), Exe: exe, StopTimeout: 400 * time.Millisecond,
		Verify: func(context.Context, int) (bool, bool) { return true, true },
	})
	if _, err := svc.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	pid, _ := gateway.IsRunning(paths.GatewayPID(os.Getenv))
	t.Cleanup(func() {
		if p, err := os.FindProcess(pid); err == nil {
			_ = p.Kill()
		}
	})

	st, err := svc.Stop(context.Background())
	if !errors.Is(err, gatewayctl.ErrStillRunning) {
		t.Fatalf("Stop error = %v, want ErrStillRunning", err)
	}
	if !st.Running {
		t.Error("a gateway that is still running must be reported as running")
	}
	if _, err := os.Stat(paths.GatewayPID(os.Getenv)); err != nil {
		t.Errorf("the PID file of a running gateway must stay: %v", err)
	}
}

func TestTheGatewayChildGetsTheServicesSettings(t *testing.T) {
	// The process environment names no config dir; only the service's lookup does.
	dir := t.TempDir()
	addr := heldGatewayAddr(t)
	t.Setenv(helperEnv, "serve")
	t.Setenv("KEYLATCH_CONFIG_DIR", "")
	t.Setenv("KEYLATCH_GATEWAY_LISTEN", "")
	vars := map[string]string{"KEYLATCH_CONFIG_DIR": dir, "KEYLATCH_GATEWAY_LISTEN": addr}
	env := func(k string) string { return vars[k] }
	exe, _ := os.Executable()
	svc := gatewayctl.New(gatewayctl.Options{
		Env: env, SigningKey: fixedKey(t), Exe: exe,
		Verify: func(context.Context, int) (bool, bool) { return true, true },
	})
	if _, err := svc.Start(context.Background()); err != nil {
		t.Fatalf("Start: %v", err)
	}
	t.Cleanup(func() { _, _ = svc.Stop(context.Background()) })
	if _, err := os.Stat(paths.GatewayPID(env)); err != nil {
		t.Errorf("the child did not use the service's config dir: %v", err)
	}
}

func TestTheProcessProbeFollowsPathsWithSpaces(t *testing.T) {
	if runtime.GOOS != "linux" && runtime.GOOS != "darwin" {
		t.Skip("no process probe tests for this system")
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(t.TempDir(), "Key Latch")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	copied := filepath.Join(dir, "keylatchd")
	data, err := os.ReadFile(self)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(copied, data, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv(helperEnv, "serve")
	t.Setenv("KEYLATCH_CONFIG_DIR", t.TempDir())
	t.Setenv("KEYLATCH_GATEWAY_LISTEN", heldGatewayAddr(t))
	if err := os.MkdirAll(paths.GatewayDir(os.Getenv), 0o700); err != nil {
		t.Fatal(err)
	}

	start := func(mode string, args ...string) *exec.Cmd {
		cmd := exec.Command(copied, args...)
		cmd.Env = append(os.Environ(), helperEnv+"="+mode)
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = cmd.Process.Kill(); _, _ = cmd.Process.Wait() })
		return cmd
	}
	gw := start("serve", "gateway", "up")
	other := start("sleep", "ui")
	time.Sleep(300 * time.Millisecond)

	if matched, checked := gatewayctl.VerifyProcess(context.Background(), gw.Process.Pid); !checked || !matched {
		t.Errorf("the gateway under a path with a space: matched=%v checked=%v", matched, checked)
	}
	if matched, checked := gatewayctl.VerifyProcess(context.Background(), other.Process.Pid); !checked || matched {
		t.Errorf("a Keylatch process that is not the gateway: matched=%v checked=%v", matched, checked)
	}
}

func TestStatusReadsThePidFile(t *testing.T) {
	svc := useHelperGateway(t, "serve")
	if err := os.MkdirAll(filepath.Dir(paths.GatewayPID(os.Getenv)), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(paths.GatewayPID(os.Getenv), []byte(strconv.Itoa(os.Getpid())+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	st := svc.Status()
	if !st.Running || st.PID != os.Getpid() {
		t.Errorf("Status = %+v", st)
	}
	if !strings.HasPrefix(st.URL, "http://127.0.0.1:") || st.Address == "" {
		t.Errorf("Status URL = %q, address = %q", st.URL, st.Address)
	}
}
