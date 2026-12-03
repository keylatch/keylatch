//go:build broker

package brokertest

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// ProjectDir returns a new empty directory for a contained run's project. On
// Linux it is under the user's home, which only the user can enter: the run is
// started as the user, so that is where a project lives. Windows and macOS get a
// shared directory the user owns: a Windows run is started with the user's own
// token too, and macOS has no contained run through the broker.
func (b *Broker) ProjectDir(t *testing.T) string {
	t.Helper()
	name := "kltest-project-" + newPassword()[:8]
	if runtime.GOOS == "linux" {
		dir := b.User.Home + "/" + name
		if res := b.AsUser(t, "mkdir", "-m", "700", dir); res.Code != 0 {
			t.Fatalf("create %s: %s", dir, res.Output())
		}
		t.Cleanup(func() { _ = b.User.runAsQuiet("rm", "-rf", dir) })
		return dir
	}
	var dir string
	var cmds [][]string
	switch runtime.GOOS {
	case "windows":
		dir = filepath.Join(`C:\Users\Public`, name)
		cmds = [][]string{{"cmd", "/c", "mkdir", dir}, {"icacls", dir, "/grant", "*S-1-1-0:(OI)(CI)F"}, {"icacls", dir, "/setowner", b.User.Name}}
	default:
		dir = "/Users/Shared/" + name
		cmds = [][]string{{"mkdir", dir}, {"chmod", "777", dir}, {"chown", b.User.Name, dir}}
	}
	remove := []string{"rm", "-rf", dir}
	if runtime.GOOS == "windows" {
		remove = []string{"cmd", "/c", "rmdir", "/s", "/q", dir}
	}
	t.Cleanup(func() { _, _ = priv(remove[0], remove[1:]...) })
	for _, c := range cmds {
		if res, err := priv(c[0], c[1:]...); err != nil || res.Code != 0 {
			t.Fatalf("prepare %s: %v %s", dir, err, firstLine(res.Output()))
		}
	}
	return dir
}

// BuildProbe compiles the hostile probe the containment suite uses into dir and
// returns its path. The sandbox mounts nothing but system directories and the
// project, so the probe has to sit in the project to run inside it.
func (b *Broker) BuildProbe(t *testing.T, dir string) string {
	t.Helper()
	out := filepath.Join(dir, "probe")
	if runtime.GOOS == "windows" {
		out += ".exe"
	}
	if msg, err := execIn(repoRoot(t), nil, "go", "build", "-o", out, "./tests/containment/testdata/probe"); err != nil {
		t.Fatalf("go build probe: %v\n%s", err, msg)
	}
	if runtime.GOOS != "windows" {
		if err := os.Chmod(out, 0o755); err != nil { //nolint:gosec // G302: an executable
			t.Fatalf("chmod %s: %v", out, err)
		}
		// The test process built it as the runner; hand it to the user, whose
		// directory it is in.
		if res, err := priv("chown", b.User.Name, out); err != nil || res.Code != 0 {
			t.Fatalf("chown %s: %v %s", out, err, firstLine(res.Output()))
		}
	}
	return out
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

// RunContained runs `keylatch run --runtime contained --extra <names> <provider>
// -- <argv...>` as the user in dir through the installed broker. The variables in
// env reach the command's sandbox by name.
func (b *Broker) RunContained(t *testing.T, dir string, env []string, provider string, argv ...string) Result {
	t.Helper()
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
	return b.AsUserIn(t, dir, env, installedKeylatch(), args...)
}

// RunContainedAsync starts RunContained and returns a function that waits for
// it. The wait function reports the failure to start a command instead of
// failing the test, so a test can call it from its own goroutine.
func (b *Broker) RunContainedAsync(dir string, env []string, provider string, argv ...string) func() (Result, error) {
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
