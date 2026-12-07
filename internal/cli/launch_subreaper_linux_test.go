//go:build linux

package cli

import (
	"fmt"
	"io"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func zombie(pid int) bool {
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		return false
	}
	s := string(b)
	return strings.HasPrefix(strings.TrimSpace(s[strings.LastIndexByte(s, ')')+1:]), "Z")
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	for range 200 {
		if cond() {
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

func reapZombiesCollectsOrphansButNotTheMainChild(t *testing.T) {
	if err := unix.Prctl(unix.PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0); err != nil {
		t.Skipf("cannot become a subreaper: %v", err)
	}
	// A double-forked orphan: the subshell exits at once and the sleeper is
	// adopted by this process, then exits.
	out, err := exec.Command("sh", "-c", "(sleep 0.3 >/dev/null 2>&1 & echo $!)").Output()
	if err != nil {
		t.Fatal(err)
	}
	orphan, err := strconv.Atoi(strings.TrimSpace(string(out)))
	if err != nil {
		t.Fatal(err)
	}
	main := exec.Command("sleep", "30")
	if err := main.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = main.Process.Kill(); _ = main.Wait() }()
	waitFor(t, "the orphan to exit", func() bool { return zombie(orphan) })

	if n := reapZombies(main.Process.Pid); n != 1 {
		t.Fatalf("reaped %d, want the orphan", n)
	}
	if zombie(orphan) {
		t.Fatal("the orphan is still a zombie")
	}

	// Once the main child has exited it is left for exec.Cmd.Wait.
	_ = main.Process.Kill()
	waitFor(t, "the main child to exit", func() bool { return zombie(main.Process.Pid) })
	if n := reapZombies(main.Process.Pid); n != 0 {
		t.Fatalf("reaped %d with only the main child exited", n)
	}
	if !zombie(main.Process.Pid) {
		t.Fatal("the main child was reaped behind exec.Cmd.Wait")
	}
	if err := main.Wait(); err == nil || strings.Contains(err.Error(), "no child") {
		t.Fatalf("Wait = %v, want the kill status", err)
	}
}

func startReaperReapsOnSIGCHLD(t *testing.T) {
	if err := unix.Prctl(unix.PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0); err != nil {
		t.Skipf("cannot become a subreaper: %v", err)
	}
	cmd := exec.Command("sh", "-c", "(sleep 0.2 >/dev/null 2>&1 & echo $!)")
	pipe, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	stop := startReaper(cmd.Process.Pid)
	defer stop()
	line, err := io.ReadAll(pipe)
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Wait(); err != nil {
		t.Fatalf("Wait lost the main child: %v", err)
	}
	orphan, _ := strconv.Atoi(strings.TrimSpace(string(line)))
	waitFor(t, "the reaper to collect the orphan", func() bool {
		_, err := os.Stat(fmt.Sprintf("/proc/%d", orphan))
		return err != nil
	})
}

// The reaper collects every exited child of its process, so it runs in a copy
// of the test binary that holds nothing else.
func TestReaper(t *testing.T) {
	out, err := reapChild().CombinedOutput()
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
}

func TestReaperInIsolation(t *testing.T) {
	if os.Getenv(reaperChildEnv) != "1" {
		return
	}
	t.Run("orphans", reapZombiesCollectsOrphansButNotTheMainChild)
	t.Run("sigchld", startReaperReapsOnSIGCHLD)
}

const reaperChildEnv = "KL_REAPER_ISOLATED"

func reapChild() *exec.Cmd {
	c := exec.Command(os.Args[0], "-test.run=^TestReaperInIsolation$", "-test.v") //nolint:gosec // G204: re-runs this test binary
	c.Env = append(os.Environ(), reaperChildEnv+"=1")
	return c
}
