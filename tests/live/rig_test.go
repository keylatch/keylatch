//go:build live

// Package live proves the providers listed in release-checks/live-proven.json
// against the real services. Each test drives the keylatch binary the way a
// user does: it stores the credential with `keylatch connection add`, then runs
// a real client through `keylatch run --runtime <mode>`. The secrets come from
// the environment of the job; a test without its secrets skips, or fails when
// REQUIRED=1.
package live

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/keylatch/keylatch/internal/config"
	"github.com/keylatch/keylatch/internal/paths"
)

const commandTimeout = 3 * time.Minute

var bins struct {
	once              sync.Once
	dir               string
	keylatch, daemond string
	err               error
}

func TestMain(m *testing.M) {
	code := m.Run()
	if bins.dir != "" {
		_ = os.RemoveAll(bins.dir)
	}
	os.Exit(code)
}

// build compiles keylatch and keylatchd once. The keylatch_e2e tag only lets
// the binary read the operator's settings from a scratch home instead of the
// real account home; the commands behave as in a release build.
func build(t *testing.T) {
	t.Helper()
	bins.once.Do(func() {
		dir, err := os.MkdirTemp("", "keylatch-live-bin")
		if err != nil {
			bins.err = err
			return
		}
		bins.dir = dir
		exe := ""
		if runtime.GOOS == "windows" {
			exe = ".exe"
		}
		bins.keylatch = filepath.Join(dir, "keylatch"+exe)
		bins.daemond = filepath.Join(dir, "keylatchd"+exe)
		for out, pkg := range map[string]string{bins.keylatch: "./cmd/keylatch", bins.daemond: "./cmd/keylatchd"} {
			cmd := exec.Command("go", "build", "-tags", "keylatch_e2e", "-o", out, pkg)
			cmd.Dir = filepath.Join("..", "..")
			cmd.Env = append(os.Environ(), "CGO_ENABLED=0")
			if b, err := cmd.CombinedOutput(); err != nil {
				bins.err = fmt.Errorf("go build %s: %w\n%s", pkg, err, b)
				return
			}
		}
	})
	if bins.err != nil {
		t.Fatal(bins.err)
	}
}

// need returns the values of the named variables. When one is unset the test
// skips, or fails under REQUIRED=1 so a nightly run cannot pass by skipping.
func need(t *testing.T, names ...string) map[string]string {
	t.Helper()
	vals := map[string]string{}
	var missing []string
	for _, n := range names {
		v := os.Getenv(n)
		if v == "" {
			missing = append(missing, n)
		}
		vals[n] = v
	}
	if len(missing) == 0 {
		return vals
	}
	if os.Getenv("REQUIRED") == "1" {
		t.Fatalf("REQUIRED=1 and %s not set: add it to the live-providers environment", strings.Join(missing, ", "))
	}
	t.Skipf("%s not set", strings.Join(missing, ", "))
	return nil
}

// rig is a throwaway user home with an isolated config, a file vault and the
// processes a mode needs.
type rig struct {
	t       *testing.T
	home    string
	cfg     string
	op      string
	runDir  string
	gwAddr  string
	secrets []string
	env     []string
}

// operatorConfig lets the caller adjust the operator's settings before the
// vault is created.
func newRig(t *testing.T, operatorConfig func(*config.Config)) *rig {
	t.Helper()
	build(t)
	home := t.TempDir()
	runDir, err := os.MkdirTemp("", "klr")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(runDir) })
	r := &rig{t: t, home: home, cfg: filepath.Join(home, ".keylatch"), op: filepath.Join(home, "operator-home"), runDir: runDir}
	for _, d := range []string{home, runDir, r.cfg, r.op} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}

	// The operator's config is the one way to keep the vault key in a file on a
	// runner with no keyring and no terminal.
	c := config.Default()
	c.AllowInsecureFileKEK = true
	if operatorConfig != nil {
		operatorConfig(&c)
	}
	if err := config.Save(paths.DefaultConfig(r.op), c); err != nil {
		t.Fatal(err)
	}

	r.env = r.baseEnv()
	r.must("", "setup", "vault", "file")
	return r
}

func (r *rig) baseEnv() []string {
	var env []string
	for _, e := range os.Environ() {
		name, _, _ := strings.Cut(e, "=")
		switch {
		case strings.HasPrefix(name, "KEYLATCH_"), strings.HasPrefix(name, "LIVE_"), strings.HasPrefix(name, "CLAUDE"), strings.HasPrefix(name, "CODEX"):
			continue
		}
		switch name {
		case "HOME", "USERPROFILE", "XDG_CONFIG_HOME", "XDG_RUNTIME_DIR", "DBUS_SESSION_BUS_ADDRESS", "REQUIRED", "GH_TOKEN", "GITHUB_TOKEN":
			continue
		case "PATH":
			e = "PATH=" + bins.dir + string(os.PathListSeparator) + os.Getenv("PATH")
		}
		env = append(env, e)
	}
	return append(env,
		"HOME="+r.home,
		"USERPROFILE="+r.home,
		"XDG_RUNTIME_DIR="+r.runDir,
		"KEYLATCH_CONFIG_DIR="+r.cfg,
		"KEYLATCH_E2E_OPERATOR_HOME="+r.op,
		"KEYLATCH_BACKEND=file",
		"GIT_TERMINAL_PROMPT=0",
		"GH_PROMPT_DISABLED=1",
		"GH_NO_UPDATE_NOTIFIER=1",
	)
}

// scrub removes every stored secret from text before it is logged.
func (r *rig) scrub(s string) string {
	for _, v := range r.secrets {
		if v != "" {
			s = strings.ReplaceAll(s, v, "[redacted]")
		}
	}
	return s
}

// keylatch runs the binary with stdin and returns stdout, stderr and the exit
// code.
func (r *rig) keylatch(stdin string, args ...string) (string, string, int) {
	r.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), commandTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, bins.keylatch, args...)
	cmd.Env = r.env
	cmd.Dir = r.home
	cmd.Stdin = strings.NewReader(stdin)
	cmd.WaitDelay = 10 * time.Second
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	err := cmd.Run()
	code := 0
	var ee *exec.ExitError
	switch {
	case err == nil:
	case errors.As(err, &ee):
		code = ee.ExitCode()
	default:
		code = -1
	}
	return r.scrub(out.String()), r.scrub(errb.String()), code
}

func (r *rig) must(stdin string, args ...string) string {
	r.t.Helper()
	out, errs, code := r.keylatch(stdin, args...)
	if code != 0 {
		r.t.Fatalf("keylatch %s: exit %d\n%s\n%s", args[0], code, out, errs)
	}
	return out
}

// connect stores one secret field in the vault through stdin, as a script would.
func (r *rig) connect(provider, field, secret string, extra ...string) {
	r.t.Helper()
	r.secrets = append(r.secrets, secret)
	args := append([]string{"connection", "add", provider, "--non-interactive", "--no-test", "-f", field + "=@-"}, extra...)
	r.must(secret, args...)
	r.allowUnattended(provider)
}

// allowUnattended writes the connection's policy document so that a caller
// with no terminal, which keylatch classifies as host, may use it. The default
// policy lets only a person at a terminal in, and `keylatch policy allow`
// refuses to run without one, so the document is written the way an operator
// would write it by hand.
func (r *rig) allowUnattended(connection string) {
	r.t.Helper()
	dir := filepath.Join(r.cfg, "policy.d")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		r.t.Fatal(err)
	}
	doc := fmt.Sprintf(`{"schema_version":2,"connection":%q,"default":"deny","callers":{"human":{"allow":true},"host":{"allow":true}}}`+"\n", connection)
	if err := os.WriteFile(filepath.Join(dir, connection+".json"), []byte(doc), 0o600); err != nil {
		r.t.Fatal(err)
	}
}

// start launches a long-running keylatch process and stops it with the test.
func (r *rig) start(name, bin string, args ...string) {
	r.t.Helper()
	var log bytes.Buffer
	cmd := exec.Command(bin, args...)
	cmd.Env = r.env
	cmd.Dir = r.home
	cmd.Stdout, cmd.Stderr = &log, &log
	if err := cmd.Start(); err != nil {
		r.t.Fatalf("start %s: %v", name, err)
	}
	done := make(chan struct{})
	go func() { _ = cmd.Wait(); close(done) }()
	r.t.Cleanup(func() {
		_ = cmd.Process.Kill()
		<-done
	})
	r.t.Cleanup(func() {
		if r.t.Failed() {
			r.t.Logf("%s log:\n%s", name, r.scrub(log.String()))
		}
	})
	r.waitFor(name, done, func() bool { return r.ready(name) })
}

func (r *rig) ready(name string) bool {
	if name == "gateway" {
		c, err := net.DialTimeout("tcp", r.gwAddr, time.Second)
		if err != nil {
			return false
		}
		_ = c.Close()
		return true
	}
	c, err := net.DialTimeout("unix", filepath.Join(r.runDir, "keylatch", "keylatchd.sock"), time.Second)
	if err != nil {
		return false
	}
	_ = c.Close()
	return true
}

func (r *rig) waitFor(name string, exited <-chan struct{}, ready func() bool) {
	r.t.Helper()
	deadline := time.Now().Add(45 * time.Second)
	for time.Now().Before(deadline) {
		select {
		case <-exited:
			r.t.Fatalf("%s exited before it was ready", name)
		default:
		}
		if ready() {
			return
		}
		time.Sleep(250 * time.Millisecond)
	}
	r.t.Fatalf("%s was not ready in time", name)
}

// startGateway runs `keylatch gateway up` on a free loopback port.
func (r *rig) startGateway() {
	r.t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		r.t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	r.gwAddr = "127.0.0.1:" + strconv.Itoa(port)
	r.env = append(r.env, "KEYLATCH_GATEWAY_ADDR="+r.gwAddr)
	r.start("gateway", bins.keylatch, "gateway", "up", "--port", strconv.Itoa(port))
}

// startDaemon runs `keylatchd serve`, which serves the placeholder and adapter
// modes.
func (r *rig) startDaemon() {
	r.t.Helper()
	r.start("keylatchd", bins.daemond, "serve", "--keylatch-bin", bins.keylatch)
}

// run is `keylatch run <connection> [--runtime <mode>] -- <command>`; it returns
// the client's stdout. A failing run fails the test with the scrubbed output.
func (r *rig) run(connection, mode string, flags []string, command ...string) string {
	r.t.Helper()
	args := []string{"run", connection, "--no-daemon-start"}
	if mode != "" {
		args = append(args, "--runtime", mode)
	}
	args = append(args, flags...)
	args = append(args, "--")
	args = append(args, command...)
	out, errs, code := r.keylatch("", args...)
	if code != 0 {
		r.t.Fatalf("keylatch %s: exit %d\nstdout:\n%s\nstderr:\n%s", strings.Join(args, " "), code, out, errs)
	}
	return out
}

// writeFile puts a client script in the rig's home.
func (r *rig) writeFile(name, content string) string {
	r.t.Helper()
	p := filepath.Join(r.home, name)
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		r.t.Fatal(err)
	}
	return p
}

func envOr(name, fallback string) string {
	if v := os.Getenv(name); v != "" {
		return v
	}
	return fallback
}
