//go:build broker && linux

package broker_test

import (
	"fmt"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/keylatch/keylatch/tests/broker/brokertest"
)

// sandboxProcesses lists, as root, the uid and the command line of the processes
// of a contained run, by name: the launcher, the sandbox's init and the probe the
// run executes. The helper itself (root, long-lived) is not one of them.
func sandboxProcesses(t *testing.T, b *brokertest.Broker) map[string]string {
	t.Helper()
	res := b.Privileged(t, "ps", "-eo", "pid=,uid=,args=")
	out := map[string]string{}
	for _, line := range strings.Split(res.Stdout, "\n") {
		f := strings.Fields(line)
		if len(f) < 3 {
			continue
		}
		switch {
		case f[2] == "keylatch-sandbox-launch", f[2] == "keylatch-sandbox-init", strings.HasSuffix(f[2], "/probe") && len(f) > 3 && f[3] == "sleep":
			out[f[0]] = f[1] + " " + strings.Join(f[2:], " ")
		}
	}
	return out
}

// hasAll reports whether the processes include each of the names.
func hasAll(procs map[string]string, names ...string) bool {
	for _, n := range names {
		found := false
		for _, d := range procs {
			found = found || strings.Contains(d, n)
		}
		if !found {
			return false
		}
	}
	return true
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

	wait := b.RunContainedAsync(project, env, brokertest.SeededConnection, probe, "sleep", "90")
	var procs map[string]string
	for deadline := time.Now().Add(30 * time.Second); time.Now().Before(deadline); time.Sleep(250 * time.Millisecond) {
		procs = sandboxProcesses(t, b)
		if hasAll(procs, "keylatch-sandbox-launch", "keylatch-sandbox-init", "/probe sleep") {
			break
		}
	}
	if !hasAll(procs, "keylatch-sandbox-launch", "keylatch-sandbox-init", "/probe sleep") {
		t.Fatalf("the contained run's launcher, init and command are not all there: %v", procs)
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
		// A process of the run can end between the listing and the checks: it is then
		// no evidence either way, and is skipped, so what is asserted is asserted of
		// the processes that were there throughout. The command outlives the checks
		// and is checked first, and at least it must be checked. Each account's
		// checks of a process run as one command: a command run as another account
		// costs a sudo, and with one sudo per check the checks of three processes
		// outlasted the command.
		var order []string
		for pid, desc := range procs {
			if strings.Contains(desc, "/probe sleep") {
				order = append([]string{pid}, order...)
			} else {
				order = append(order, pid)
			}
		}
		// What root, the user and the other user report for a process: whether each of its
		// environment and memory map files could be read, and whether its memory
		// could be opened, which is where the kernel decides whether the caller
		// may attach to it; nothing is read, so the run is not disturbed.
		const access = `pid=$1
for f in environ maps; do
  if head -c1 "/proc/$pid/$f" >/dev/null 2>&1; then echo "$f=reached"; else echo "$f=blocked"; fi
done
if (exec 3< "/proc/$pid/mem") 2>/dev/null; then echo "mem=reached"; else echo "mem=blocked"; fi`
		// A check is a sudo and a few reads; this is far beyond that and well
		// inside the command's 90 seconds.
		const checkDeadline = "20"
		commandChecked := false
		for _, pid := range order {
			desc := procs[pid]
			began := time.Now()
			gone := func() bool { return b.Privileged(t, "test", "-d", "/proc/"+pid).Code != 0 }
			var problems []string
			note := func(format string, a ...any) { problems = append(problems, fmt.Sprintf(format, a...)) }
			// Every check has a deadline. A refused route answers at once; only an
			// attach that succeeds waits, for the process to stop, so a check that
			// runs out of time names a route that was not refused.
			bounded := func(who string, run func(*testing.T, string, ...string) brokertest.Result, args ...string) brokertest.Result {
				t.Helper()
				res := run(t, "timeout", append([]string{"-k", "5", checkDeadline}, args...)...)
				if res.Code == 124 || res.Code == 137 {
					t.Fatalf("%s's check of process %s (%s) did not finish within %ss: a route was not refused, and waited:\n%s", who, pid, desc, checkDeadline, res.Output())
				}
				return res
			}
			// The controls, chosen by what the process is: the user reads the
			// command's environment (the command is the probe after its exec, which
			// leaves it dumpable), and root reads every file, so a refusal below is the
			// kernel's and not a probe or a path that does not work. The user's
			// control only reads: an attach by the user succeeds, stops the command
			// and waited for its stop until the run ended. The launcher holds the
			// scan's plan and is undumpable on purpose: even its own user is refused,
			// attach included, so nothing waits.
			isCommand := strings.Contains(desc, "/probe sleep")
			switch {
			case strings.Contains(desc, "keylatch-sandbox-launch"):
				own := bounded("the user", b.AsUser, probe, "ptrace", pid)
				for _, route := range []string{"ptrace-attach", "proc-mem", "proc-environ", "process-vm-readv"} {
					if !strings.Contains(own.Stdout, route+"=blocked") {
						note("the launcher of the run, which holds the scan's plan, is readable by its own user (%s):\n%s", route, own.Output())
					}
				}
			case isCommand:
				own := bounded("the user", b.AsUser, "sh", "-c", access, "sh", pid)
				if !strings.Contains(own.Stdout, "environ=reached") && !gone() {
					t.Fatalf("the user cannot read the environment of the command (process %s), so the other user's refusal proves nothing:\n%s", pid, own.Output())
				}
			}
			root := bounded("root", b.Privileged, "sh", "-c", access, "sh", pid)
			other := bounded("another user", b.AsOther, "sh", "-c", `"$1" ptrace "$2"; shift; `+access, "sh", dir+"/probe", pid)
			if !strings.Contains(other.Stdout, "ptrace-attach=blocked") || !strings.Contains(other.Stdout, "proc-environ=blocked") {
				note("another user's attempt on process %s did not report its routes as blocked:\n%s", pid, other.Output())
			}
			if strings.Contains(other.Stdout, "=reached") {
				note("another user reached process %s of the run:\n%s", pid, other.Stdout)
			}
			t.Logf("process %s (%s) checked in %v", pid, desc, time.Since(began).Round(time.Millisecond))
			if gone() {
				continue
			}
			for _, what := range []string{"environ", "maps", "mem"} {
				if !strings.Contains(root.Stdout, what+"=reached") {
					t.Fatalf("root cannot reach /proc/%s/%s, so the other user's refusal proves nothing:\n%s", pid, what, root.Output())
				}
			}
			for _, p := range problems {
				t.Error(p)
			}
			commandChecked = commandChecked || isCommand
		}
		if !commandChecked {
			t.Error("the command of the run was gone before it could be checked, so nothing was shown of another user's access to the run")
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
		switch {
		case strings.Contains(res.Stdout, "refused 13"), strings.Contains(res.Stdout, "refused 1\n"):
		case strings.Contains(res.Stdout, "connected"):
			t.Errorf("the user connected to the sandbox helper's socket:\n%s", res.Output())
		default:
			t.Fatalf("python3 did not report whether the socket could be opened (is it installed?):\n%s", res.Output())
		}
		if res := b.AsUser(t, "ls", "/run/keylatch-sandbox"); res.Code == 0 {
			t.Errorf("the user listed the helper's directory:\n%s", res.Output())
		}
	})

	// The run lasts its 90 seconds and no longer: one that is still there after
	// that is held by something, and the process tree says what.
	type outcome struct {
		res brokertest.Result
		err error
	}
	ended := make(chan outcome, 1)
	go func() { res, err := wait(); ended <- outcome{res, err} }()
	select {
	case o := <-ended:
		if o.err != nil {
			t.Fatalf("the run could not start: %v", o.err)
		} else if o.res.Code != 0 {
			t.Fatalf("the run exited %d:\n%s", o.res.Code, strings.ReplaceAll(o.res.Output(), value, "<value>"))
		}
	case <-time.After(150 * time.Second):
		tree := b.Privileged(t, "sh", "-c", `ps -eo pid,ppid,stat,wchan:30,cmd | grep -E 'keylatch|probe' | grep -v grep
for p in $(pgrep -f 'probe sleep|keylatch-sandbox'); do echo "$p: $(grep -E '^(State|TracerPid)' /proc/$p/status | tr '\n\t' '  ')"; done`)
		t.Fatalf("the run was still going 150 seconds after it began (it sleeps 90):\n%s", tree.Output())
	}

	t.Run("the sandbox reaches the project and nothing of the broker's", func(t *testing.T) {
		// A file in the project is read, which is the control for a route being
		// open at all; the broker's directories are not mounted.
		res := b.RunContained(t, project, env, brokertest.SeededConnection, probe, "read", probe)
		if !strings.Contains(res.Stdout, "read=reached") {
			t.Fatalf("the sandbox could not read a file of its project:\n%s", res.Output())
		}
		res = b.RunContained(t, project, env, brokertest.SeededConnection, probe, "list", "/var/lib")
		if !strings.Contains(res.Stdout, "list=blocked") {
			t.Fatalf("the sandbox could list /var/lib, where the broker's state is:\n%s", res.Output())
		}
	})
}
