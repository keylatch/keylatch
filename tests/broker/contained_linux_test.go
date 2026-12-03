//go:build broker && linux

package broker_test

import (
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/keylatch/keylatch/tests/broker/brokertest"
)

// containedFixture adopts the seeded connection with a policy that lets a host
// caller run it contained, and returns a project in the user's home with the
// probe in it.
func containedFixture(t *testing.T, b *brokertest.Broker) (project, probe, value string) {
	t.Helper()
	b.RequirePresence(t)
	value = containedKey(t)
	b.SeedUserStore(t, value)
	b.WritePolicy(t, brokertest.SeededConnection, `{"schema_version":2,"connection":"`+brokertest.SeededConnection+`","default":"deny","callers":{"host":{"allow":true,"runtimes":["contained"],"approval":"auto"},"human":{"allow":true},"agent":"deny","service":"deny"}}`)
	if res := b.Adopt(t); res.Code != 0 {
		t.Fatalf("broker adopt exited %d:\n%s", res.Code, strings.ReplaceAll(res.Output(), value, "<value>"))
	}
	project = b.ProjectDir(t)
	return project, b.BuildProbe(t, project), value
}

// sandboxProcesses lists, as root, the uid and the command line of every process
// of a contained run: the launcher, the sandbox's init and what they started.
func sandboxProcesses(t *testing.T, b *brokertest.Broker) map[string]string {
	t.Helper()
	res := b.Privileged(t, "ps", "-eo", "pid=,uid=,args=")
	out := map[string]string{}
	for _, line := range strings.Split(res.Stdout, "\n") {
		f := strings.Fields(line)
		if len(f) >= 3 && (strings.HasPrefix(f[2], "keylatch-sandbox-") || strings.HasSuffix(f[2], "/probe")) {
			out[f[0]] = f[1] + " " + strings.Join(f[2:], " ")
		}
	}
	return out
}

// TestPlatformsLinuxContainedRunsAsTheCaller starts a contained run from a
// project in the user's home through the installed broker and checks who it runs
// as, what other accounts can reach of it, and that the broker's state is not in
// it. The sandbox helper starts the run as the uid it reads from the user's own
// connection, so every process of the run belongs to the user, the kernel
// applies the user's permissions to every path, and a project under a home the
// broker cannot enter works.
func TestPlatformsLinuxContainedRunsAsTheCaller(t *testing.T) {
	b := brokertest.Setup(t)
	project, probe, value := containedFixture(t, b)
	uid := strings.TrimSpace(b.Privileged(t, "id", "-u", b.User.Name).Stdout)
	if _, err := strconv.Atoi(uid); err != nil {
		t.Fatalf("uid of %s: %q", b.User.Name, uid)
	}
	if !strings.HasPrefix(project, b.User.Home+"/") {
		t.Fatalf("the project %s is not under the user's home %s", project, b.User.Home)
	}
	env := []string{"PROBE_EXPAND=1"}

	wait := b.RunContainedAsync(project, env, brokertest.SeededConnection, probe, "sleep", "40")
	var procs map[string]string
	for deadline := time.Now().Add(30 * time.Second); time.Now().Before(deadline); time.Sleep(250 * time.Millisecond) {
		procs = sandboxProcesses(t, b)
		if len(procs) >= 3 {
			break
		}
	}
	if len(procs) < 3 {
		t.Fatalf("the contained run's processes are not there: %v", procs)
	}

	t.Run("every process of the run is the user's", func(t *testing.T) {
		seenInit := false
		for pid, desc := range procs {
			if got, _, _ := strings.Cut(desc, " "); got != uid {
				t.Errorf("process %s (%s) runs as uid %s, not the user's %s", pid, desc, got, uid)
			}
			seenInit = seenInit || strings.Contains(desc, "keylatch-sandbox-init")
		}
		if !seenInit {
			t.Errorf("no sandbox init among %v", procs)
		}
	})

	t.Run("another user cannot attach to or read the run", func(t *testing.T) {
		shared := b.Privileged(t, "sh", "-c", `d=/opt/klother-$$; mkdir -p "$d" && cp "$1" "$d/probe" && chmod 755 "$d" "$d/probe" && echo "$d"`, "sh", probe)
		dir := strings.TrimSpace(shared.Stdout)
		if dir == "" {
			t.Fatalf("could not stage the probe for the other user: %s", shared.Output())
		}
		t.Cleanup(func() { b.Privileged(t, "rm", "-rf", dir) })
		for pid := range procs {
			out := b.AsOther(t, dir+"/probe", "ptrace", pid)
			if strings.Contains(out.Stdout, "=reached") {
				t.Errorf("another user reached process %s of the run:\n%s", pid, out.Stdout)
			}
			for _, path := range []string{"environ", "mem", "maps"} {
				res := b.AsOther(t, "sh", "-c", `head -c1 "/proc/$1/$2" >/dev/null 2>&1`, "sh", pid, path)
				if res.Code == 0 {
					t.Errorf("another user read /proc/%s/%s", pid, path)
				}
			}
		}
	})

	t.Run("the helper's socket and directory are closed to the user", func(t *testing.T) {
		res := b.AsUser(t, "python3", "-c", `
import socket, sys
s = socket.socket(socket.AF_UNIX)
try:
    s.connect('/run/keylatch-sandbox/sandbox.sock')
except OSError as e:
    print('refused', e.errno)
    sys.exit(0)
print('connected')
sys.exit(1)`)
		if res.Code != 0 {
			t.Errorf("the user connected to the sandbox helper's socket:\n%s", res.Output())
		}
		if res := b.AsUser(t, "ls", "/run/keylatch-sandbox"); res.Code == 0 {
			t.Errorf("the user listed the helper's directory:\n%s", res.Output())
		}
	})

	if res, err := wait(); err != nil {
		t.Fatalf("the run could not start: %v", err)
	} else if res.Code != 0 {
		t.Fatalf("the run exited %d:\n%s", res.Code, strings.ReplaceAll(res.Output(), value, "<value>"))
	}

	t.Run("the broker's state is not in the sandbox", func(t *testing.T) {
		res := b.RunContained(t, project, env, brokertest.SeededConnection, probe, "read", "/var/lib/keylatch/keys")
		if !strings.Contains(res.Stdout, "read=blocked") {
			t.Fatalf("the sandbox could read the broker's state:\n%s", res.Output())
		}
	})
}
