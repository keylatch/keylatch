//go:build broker && darwin

package broker_test

import (
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/keylatch/keylatch/tests/broker/brokertest"
)

// macSandboxSocket is the sandbox helper's socket.
const macSandboxSocket = "/var/run/dev.keylatch.sandbox.sock"

// macSandboxProcesses lists, as root, the uid and the command line of every
// process of a contained run: the launcher the helper starts and the command it
// runs under Seatbelt, which sandbox-exec replaces itself with. The helper is not
// one of them; it is root's.
func macSandboxProcesses(t *testing.T, b *brokertest.Broker) map[string]string {
	t.Helper()
	res := b.Privileged(t, "ps", "-axo", "pid=,uid=,command=")
	out := map[string]string{}
	for _, line := range strings.Split(res.Stdout, "\n") {
		f := strings.Fields(line)
		if len(f) >= 3 && (f[2] == "keylatch-sandbox-launch" || strings.HasSuffix(f[2], "/probe")) {
			out[f[0]] = f[1] + " " + strings.Join(f[2:], " ")
		}
	}
	return out
}

// TestPlatformsMacContainedRunsAsTheCaller starts a contained run from a project
// in the user's home through the installed broker and checks who it runs as,
// what other accounts can reach of it, and that the broker's state is not in it.
// The sandbox helper starts the run as the uid it reads from the user's own
// connection, so every process of the run belongs to the user and the system
// applies the user's permissions to every path.
func TestPlatformsMacContainedRunsAsTheCaller(t *testing.T) {
	b := brokertest.Setup(t)
	project, probe, value := containedFixture(t, b)
	uid := strings.TrimSpace(b.Privileged(t, "id", "-u", b.User.Name).Stdout)
	if uid == "" || uid == "0" {
		t.Fatalf("uid of %s: %q", b.User.Name, uid)
	}
	if !strings.HasPrefix(project, b.User.Home+"/") {
		t.Fatalf("the project %s is not under the user's home %s", project, b.User.Home)
	}
	env := []string{"PROBE_EXPAND=1"}

	wait := b.RunContainedAsync(project, env, brokertest.SeededConnection, probe, "sleep", "40")
	var procs map[string]string
	for deadline := time.Now().Add(30 * time.Second); time.Now().Before(deadline); time.Sleep(250 * time.Millisecond) {
		procs = macSandboxProcesses(t, b)
		if len(procs) >= 2 {
			break
		}
	}
	if len(procs) < 2 {
		t.Fatalf("the contained run's processes are not there: %v", procs)
	}

	t.Run("every process of the run is the user's", func(t *testing.T) {
		launcher, command := false, false
		for pid, desc := range procs {
			if got, _, _ := strings.Cut(desc, " "); got != uid {
				t.Errorf("process %s (%s) runs as uid %s, not the user's %s", pid, desc, got, uid)
			}
			launcher = launcher || strings.Contains(desc, "keylatch-sandbox-launch")
			command = command || strings.Contains(desc, "/probe")
		}
		if !launcher || !command {
			t.Errorf("want the launcher and the command among %v", procs)
		}
	})

	t.Run("another user cannot read or attach to the run", func(t *testing.T) {
		if _, err := exec.LookPath("vmmap"); err != nil {
			t.Fatalf("vmmap is needed to try to map the run's memory: %v", err)
		}
		for pid, desc := range procs {
			// The control: the user's own ps shows the command's environment, so
			// another user's empty answer is the system's and not a command that
			// shows none. The launcher has an empty environment of its own.
			if own := b.AsUser(t, "ps", "-Eww", "-o", "command=", "-p", pid); strings.Contains(desc, "/probe") && !strings.Contains(own.Output(), "HTTPS_PROXY") {
				t.Fatalf("the user's own ps does not show process %s's environment, so another user's refusal proves nothing:\n%s", pid, own.Output())
			}
			// The environment of another account's process is never shown, and
			// it holds the run's proxy password and the placeholder.
			out := b.AsOther(t, "ps", "-Eww", "-o", "command=", "-p", pid)
			for _, secret := range []string{"HTTPS_PROXY", "klph_", "keylatch:"} {
				if strings.Contains(out.Output(), secret) {
					t.Errorf("another user read %q from process %s:\n%s", secret, pid, out.Output())
				}
			}
			if res := b.AsOther(t, "vmmap", pid); res.Code == 0 {
				t.Errorf("another user mapped the memory of process %s:\n%s", pid, res.Output())
			}
		}
	})

	t.Run("the helper's socket is closed to every account but the broker's", func(t *testing.T) {
		got := strings.TrimSpace(b.Privileged(t, "stat", "-f", "%Su %Sg %Lp", macSandboxSocket).Stdout)
		if got != "root _keylatch 660" {
			t.Errorf("the socket is %q, want owner root, group _keylatch, mode 660", got)
		}
		// The project is closed to other accounts, so a copy they can run is staged.
		shared := "/Users/Shared/klsock-" + filepath.Base(project)
		if res := b.Privileged(t, "install", "-m", "755", probe, shared); res.Code != 0 {
			t.Fatalf("stage the probe: %s", res.Output())
		}
		t.Cleanup(func() { b.Privileged(t, "rm", "-f", shared) })
		// The control: the helper's group connects to its socket (the probe runs as
		// the broker's account), so a refusal below is the system's and not a probe
		// that cannot connect.
		if res := b.Privileged(t, "sudo", "-u", "_keylatch", shared, "dial-unix", macSandboxSocket); !strings.Contains(res.Stdout, "dial-unix=connected") {
			t.Fatalf("the broker's own account could not connect to the helper's socket, so a refusal proves nothing:\n%s", res.Output())
		}
		for name, run := range map[string]func(*testing.T, string, ...string) brokertest.Result{"the user": b.AsUser, "another user": b.AsOther} {
			if res := run(t, shared, "dial-unix", macSandboxSocket); !strings.Contains(res.Stdout, "dial-unix=denied") {
				t.Errorf("%s was not refused the helper's socket:\n%s", name, res.Output())
			}
		}
	})

	if res, err := wait(); err != nil {
		t.Fatalf("the run could not start: %v", err)
	} else if res.Code != 0 {
		t.Fatalf("the run exited %d:\n%s", res.Code, strings.ReplaceAll(res.Output(), value, "<value>"))
	}

	t.Run("the broker's state is not in the sandbox", func(t *testing.T) {
		// A file of the project is read: the control for a route being open at all.
		res := b.RunContained(t, project, env, brokertest.SeededConnection, probe, "read", probe)
		if !strings.Contains(res.Stdout, "read=reached") {
			t.Fatalf("the sandbox could not read a file of its project:\n%s", res.Output())
		}
		res = b.RunContained(t, project, env, brokertest.SeededConnection, probe, "read", "/var/db/keylatch/keys")
		if !strings.Contains(res.Stdout, "read=blocked") {
			t.Fatalf("the sandbox could read the broker's state:\n%s", res.Output())
		}
		b.AssertStateUnreadable(t)
	})

	t.Run("the broker's state is not a project", func(t *testing.T) {
		res := b.RunContained(t, "/var/db/keylatch", env, brokertest.SeededConnection, probe, "sleep", "0")
		if res.Code == 0 || !strings.Contains(res.Output(), "is not available to contained runs") {
			t.Fatalf("a run in the broker's state directory was not refused as such (exit %d):\n%s", res.Code, res.Output())
		}
	})

	t.Run("a project the user does not own is refused", func(t *testing.T) {
		dir := "/Users/Shared/klroot-" + filepath.Base(project)
		for _, c := range [][]string{{"mkdir", dir}, {"chmod", "755", dir}} {
			if res := b.Privileged(t, c[0], c[1:]...); res.Code != 0 {
				t.Fatalf("prepare %s: %s", dir, res.Output())
			}
		}
		t.Cleanup(func() { b.Privileged(t, "rm", "-rf", dir) })
		res := b.RunContained(t, dir, env, brokertest.SeededConnection, probe, "sleep", "0")
		if res.Code == 0 || !strings.Contains(res.Output(), "is not owned by you") {
			t.Fatalf("a run in a directory of root's was not refused for its owner (exit %d):\n%s", res.Code, res.Output())
		}
	})
}
