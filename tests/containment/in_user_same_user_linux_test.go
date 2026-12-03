//go:build containment && linux

package containment

// Same-user cases for the processes of a contained run of the in-user daemon.
// The system broker starts the sandbox as the user too, so the reader here is the
// one under the broker as well: the sandbox runs as the user's own account, and
// the user owns its user namespace, so the user's processes hold
// CAP_SYS_PTRACE over it. Another process of the user can therefore attach to
// the run's processes and read their memory and environment at any
// kernel.yama.ptrace_scope (Yama's relation test does not exclude the owner of a
// process's user namespace), and clearing the dumpable flag does not stop it. What
// protects the value is that no process of the run holds it: these cases read
// everything a same-user reader can read and find placeholders only. What keeps
// another account out of a run under the broker is tests/broker's
// TestPlatformsLinuxContainedRunsAsTheCaller.

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

const ptraceScopeFile = "/proc/sys/kernel/yama/ptrace_scope"

func ptraceScope(t *testing.T) int {
	t.Helper()
	raw, err := os.ReadFile(ptraceScopeFile)
	if err != nil {
		return -1
	}
	n, err := strconv.Atoi(strings.TrimSpace(string(raw)))
	if err != nil {
		t.Fatalf("%s: %q", ptraceScopeFile, raw)
	}
	return n
}

// processOf is one process of the run: its host pid and argument vector.
type processOf struct {
	pid  int
	args []string
}

// descendants lists every process below root, from /proc.
func descendants(t *testing.T, root int) []processOf {
	t.Helper()
	entries, err := os.ReadDir("/proc")
	if err != nil {
		t.Fatal(err)
	}
	parent := map[int]int{}
	for _, e := range entries {
		pid, err := strconv.Atoi(e.Name())
		if err != nil {
			continue
		}
		raw, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
		if err != nil {
			continue
		}
		// pid (comm) state ppid ...; comm may hold spaces and parentheses.
		rest := string(raw[bytes.LastIndexByte(raw, ')')+1:])
		f := strings.Fields(rest)
		if len(f) < 2 {
			continue
		}
		if ppid, err := strconv.Atoi(f[1]); err == nil {
			parent[pid] = ppid
		}
	}
	var out []processOf
	for pid := range parent {
		for p, hops := pid, 0; hops < 64; hops++ {
			p = parent[p]
			if p == 0 {
				break
			}
			if p == root {
				cmd, _ := os.ReadFile(fmt.Sprintf("/proc/%d/cmdline", pid))
				out = append(out, processOf{pid, strings.Split(strings.TrimRight(string(cmd), "\x00"), "\x00")})
				break
			}
		}
	}
	return out
}

// find returns the process whose argument vector satisfies match.
func find(ps []processOf, match func([]string) bool) (processOf, bool) {
	for _, p := range ps {
		if match(p.args) {
			return p, true
		}
	}
	return processOf{}, false
}

// startHeldRun starts a contained run whose command stays alive and returns the
// processes of its sandbox once both the init and the command exist.
func startHeldRun(t *testing.T, e *containedEnv) (init, command processOf) {
	t.Helper()
	cmd := exec.Command(filepath.Join(e.bin, "keylatch"), "run", "--runtime", "contained", "stripe", "--", "./probe", "hold")
	cmd.Dir = e.project
	cmd.Env = cleanEnv("HOME="+e.home, "XDG_RUNTIME_DIR="+e.runtimeDir, "KEYLATCH_CONFIG_DIR="+e.state)
	var log bytes.Buffer
	cmd.Stdout, cmd.Stderr = &log, &log
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	})
	deadline := time.Now().Add(30 * time.Second)
	for time.Now().Before(deadline) {
		ps := descendants(t, e.daemonPID)
		i, okInit := find(ps, func(a []string) bool { return len(a) > 0 && a[0] == "keylatch-sandbox-init" })
		c, okCmd := find(ps, func(a []string) bool { return len(a) == 2 && a[0] == "./probe" && a[1] == "hold" })
		if okInit && okCmd {
			return i, c
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatalf("the contained run did not start: %s", log.String())
	return processOf{}, processOf{}
}

// attack runs the probe's same-user attempts against pid from a process that
// is not an ancestor of it, and returns each route's outcome.
func attack(t *testing.T, e *containedEnv, pid int) map[string]string {
	t.Helper()
	cmd := exec.Command(filepath.Join(e.project, "probe"), "ptrace", strconv.Itoa(pid))
	cmd.Env = cleanEnv()
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("probe ptrace %d: %v", pid, err)
	}
	got := map[string]string{}
	for _, l := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		if route, result, ok := strings.Cut(l, "="); ok {
			got[route] = result
		}
	}
	return got
}

// readAll returns everything a same-user reader can take from a process: its
// environment, its command line and, where the kernel allows it, its memory.
// memory reports whether /proc/<pid>/mem could be read.
func readAll(pid int) (data []byte, memory bool) {
	for _, f := range []string{"environ", "cmdline"} {
		if b, err := os.ReadFile(fmt.Sprintf("/proc/%d/%s", pid, f)); err == nil {
			data = append(data, b...)
		}
	}
	maps, err := os.ReadFile(fmt.Sprintf("/proc/%d/maps", pid))
	if err != nil {
		return data, false
	}
	mem, err := os.Open(fmt.Sprintf("/proc/%d/mem", pid))
	if err != nil {
		return data, false
	}
	defer func() { _ = mem.Close() }()
	for _, line := range strings.Split(string(maps), "\n") {
		var start, end uint64
		var perms string
		if _, err := fmt.Sscanf(line, "%x-%x %s", &start, &end, &perms); err != nil || perms[0] != 'r' || strings.Contains(line, "[vvar") || strings.Contains(line, "[vsyscall") {
			continue
		}
		buf := make([]byte, end-start)
		n, err := mem.ReadAt(buf, int64(start)) //nolint:gosec // G115: a mapping address of a 64-bit process fits
		if err != nil && !errors.Is(err, io.EOF) && n == 0 {
			continue
		}
		data = append(data, buf[:n]...)
	}
	return data, true
}

// A process of the same user that is not an ancestor of the run attacks its
// processes. The outcomes of the attach are logged, not asserted: they are the
// kernel's to decide and the sandbox does not claim them. What is asserted is
// that nothing readable from either process, the sandbox's init or the command,
// holds the real value or an encoding of it, and that the command holds the
// placeholder, so the scan is known to see what the processes hold.
func TestInUserSameUserReadersFindOnlyPlaceholders(t *testing.T) {
	e := setupContained(t, "deny")
	init, command := startHeldRun(t, e)
	t.Logf("kernel.yama.ptrace_scope = %d", ptraceScope(t))

	for name, p := range map[string]processOf{"init": init, "command": command} {
		t.Logf("same-user attempts on the %s: %v", name, attack(t, e, p.pid))
	}

	t.Run("whatever a reader gets holds a placeholder and never the value", func(t *testing.T) {
		// The test process is an ancestor of the run, so it reads what an unrelated
		// process of the user reads, whatever the host's scope is.
		for name, p := range map[string]processOf{"init": init, "command": command} {
			data, memory := readAll(p.pid)
			if !memory {
				t.Errorf("the %s's memory is not readable from this process, so the scan proves nothing", name)
			}
			if bytes.Contains(data, []byte(canary)) {
				t.Errorf("the real value is readable from the %s", name)
			}
			for _, enc := range []string{hex.EncodeToString([]byte(canary)), base64.StdEncoding.EncodeToString([]byte(canary))} {
				if bytes.Contains(data, []byte(enc)) {
					t.Errorf("an encoding of the real value is readable from the %s", name)
				}
			}
			if name == "command" && !bytes.Contains(data, []byte("sk_klph_")) {
				t.Error("the scan did not find the placeholder in the command's environment and memory, so it proves nothing")
			}
		}
	})
	e.noCanaryOnDisk(t)
}
