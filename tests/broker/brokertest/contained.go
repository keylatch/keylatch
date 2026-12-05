//go:build broker

package brokertest

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
)

// ProjectDir returns a new empty directory for a contained run's project. On
// Linux and macOS it is under the user's home, which only the user can enter:
// the run is started as the user, so that is where a project lives. Windows
// gets a shared directory the user owns; its run is started with the user's own
// token too.
func (b *Broker) ProjectDir(t *testing.T) string {
	t.Helper()
	name := "kltest-project-" + newPassword()[:8]
	if runtime.GOOS != "windows" {
		dir := b.User.Home + "/" + name
		if res := b.AsUser(t, "mkdir", "-m", "700", dir); res.Code != 0 {
			t.Fatalf("create %s: %s", dir, res.Output())
		}
		t.Cleanup(func() { _ = b.User.runAsQuiet("rm", "-rf", dir) })
		return dir
	}
	dir := filepath.Join(`C:\Users\Public`, name)
	cmds := [][]string{{"cmd", "/c", "mkdir", dir}, {"icacls", dir, "/grant", "*S-1-1-0:(OI)(CI)F"}, {"icacls", dir, "/setowner", b.User.Name}}
	remove := []string{"cmd", "/c", "rmdir", "/s", "/q", dir}
	t.Cleanup(func() { _, _ = priv(remove[0], remove[1:]...) })
	for _, c := range cmds {
		if res, err := priv(c[0], c[1:]...); err != nil || res.Code != 0 {
			t.Fatalf("prepare %s: %v %s", dir, err, firstLine(res.Output()))
		}
	}
	return dir
}

// BuildProbe compiles the hostile probe the containment suite uses and puts it
// in dir, which the user owns, and returns its path. The sandbox mounts nothing
// but system directories and the project, so the probe has to sit in the project
// to run inside it. The runner cannot write to a project only the user can enter:
// the probe is built in a directory of its own and installed into the project as
// the user.
func (b *Broker) BuildProbe(t *testing.T, dir string) string {
	t.Helper()
	name := "probe"
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	built := filepath.Join(t.TempDir(), name)
	if msg, err := execIn(repoRoot(t), nil, "go", "build", "-o", built, "./tests/containment/testdata/probe"); err != nil {
		t.Fatalf("go build probe: %v\n%s", err, msg)
	}
	out := filepath.Join(dir, name)
	if runtime.GOOS == "windows" {
		// The project's access list lets every account write; the runner's copy
		// inherits it.
		data, err := os.ReadFile(built)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(out, data, 0o755); err != nil { //nolint:gosec // G306: an executable
			t.Fatalf("write %s: %v", out, err)
		}
		return out
	}
	// BSD and GNU install both take -o and -m; root writes the file, the user owns it.
	if res, err := priv("install", "-o", b.User.Name, "-m", "755", built, out); err != nil || res.Code != 0 {
		t.Fatalf("install %s: %v %s", out, err, firstLine(res.Output()))
	}
	return out
}

// BuildGoProgram compiles the main package at pkg (relative to the repository)
// (built with tags) and installs it in dir, which the user owns, as name. It
// returns the path.
// The runner cannot write to a project only the user can enter, so the file is
// built in a directory of its own and installed as the user.
func (b *Broker) BuildGoProgram(t *testing.T, dir, pkg, name string, tags ...string) string {
	t.Helper()
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	built := filepath.Join(t.TempDir(), name)
	args := []string{"build", "-o", built}
	if len(tags) > 0 {
		args = append(args, "-tags", strings.Join(tags, ","))
	}
	if msg, err := execIn(repoRoot(t), nil, "go", append(args, pkg)...); err != nil {
		t.Fatalf("go build %s: %v\n%s", pkg, err, msg)
	}
	out := filepath.Join(dir, name)
	if res, err := priv("install", "-o", b.User.Name, "-m", "755", built, out); err != nil || res.Code != 0 {
		t.Fatalf("install %s: %v %s", out, err, firstLine(res.Output()))
	}
	return out
}

// AuditTail returns the last n entries of the audit log, read as the user.
func (b *Broker) AuditTail(t *testing.T, n int) string {
	t.Helper()
	res := b.AsUser(t, installedKeylatch(), "audit", "tail", "-n", strconv.Itoa(n))
	if res.Code != 0 {
		t.Fatalf("keylatch audit tail exited %d:\n%s", res.Code, res.Output())
	}
	return res.Output()
}

// AsUserIn runs a command as the unprivileged user in dir.
func (b *Broker) AsUserIn(t *testing.T, dir string, extra []string, name string, args ...string) Result {
	t.Helper()
	res, err := b.User.runAsIn(dir, append(append([]string{}, b.UserEnv...), extra...), "", name, args...)
	if err != nil {
		t.Fatalf("run %s as %s: %v", name, b.User.Name, err)
	}
	return res
}

// containedArgs is the command line of a contained run: the variables in env
// reach the sandbox by name.
func containedArgs(env []string, provider string, argv []string) []string {
	var names []string
	for _, kv := range env {
		name, _, _ := strings.Cut(kv, "=")
		names = append(names, name)
	}
	args := []string{"run", "--runtime", "contained"}
	if len(names) > 0 {
		args = append(args, "--extra", strings.Join(names, ","))
	}
	args = append(append(args, provider, "--"), argv...)
	return args
}

// RunContained runs `keylatch run --runtime contained --extra <names> <provider>
// -- <argv...>` as the user in dir through the installed broker. The variables in
// env reach the command's sandbox by name.
func (b *Broker) RunContained(t *testing.T, dir string, env []string, provider string, argv ...string) Result {
	t.Helper()
	args := containedArgs(env, provider, argv)
	return b.AsUserIn(t, dir, env, installedKeylatch(), args...)
}

// RunContainedAsync starts RunContained and returns a function that waits for
// it. The wait function reports the failure to start a command instead of
// failing the test, so a test can call it from its own goroutine.
func (b *Broker) RunContainedAsync(dir string, env []string, provider string, argv ...string) func() (Result, error) {
	args := containedArgs(env, provider, argv)
	type outcome struct {
		res Result
		err error
	}
	done := make(chan outcome, 1)
	go func() {
		res, err := b.User.runAsIn(dir, append(append([]string{}, b.UserEnv...), env...), "", installedKeylatch(), args...)
		done <- outcome{res, err}
	}()
	return func() (Result, error) {
		o := <-done
		return o.res, o.err
	}
}

// UseTestUpstream points host at addr for the contained runs of the next
// broker start, trusting the certificate authority in caPEM for it, and
// restarts the broker. It needs the broker CI's build (the keylatch_ci_upstream
// tag), which reads the file this writes, and root or an administrator to write
// it. The file is removed when the test ends.
func (b *Broker) UseTestUpstream(t *testing.T, host, addr string, caPEM []byte) {
	t.Helper()
	body, err := json.Marshal(map[string]string{"host": host, "addr": addr, "ca_pem": string(caPEM)})
	if err != nil {
		t.Fatal(err)
	}
	var file string
	if runtime.GOOS == "windows" {
		file = filepath.Join(winRoot("ProgramData"), "keylatch-admin", "keylatch-ci-upstream.json")
		if err := os.WriteFile(file, body, 0o600); err != nil {
			t.Fatalf("write %s: %v", file, err)
		}
		t.Cleanup(func() { _ = os.Remove(file) })
	} else {
		file = "/etc/keylatch/keylatch-ci-upstream.json"
		for _, c := range [][]string{{"mkdir", "-p", "/etc/keylatch"}} {
			if res, err := priv(c[0], c[1:]...); err != nil || res.Code != 0 {
				t.Fatalf("prepare /etc/keylatch: %v %s", err, firstLine(res.Output()))
			}
		}
		res, err := execCmd(os.Environ(), string(body), "sudo", "-n", "tee", file)
		if err != nil || res.Code != 0 {
			t.Fatalf("write %s: %v %s", file, err, firstLine(res.Output()))
		}
		for _, c := range [][]string{{"chown", "0:0", file}, {"chmod", "644", file}} {
			if res, err := priv(c[0], c[1:]...); err != nil || res.Code != 0 {
				t.Fatalf("%v: %v %s", c, err, firstLine(res.Output()))
			}
		}
		t.Cleanup(func() { _, _ = priv("rm", "-f", file) })
	}
	b.RestartBroker(t)
}
