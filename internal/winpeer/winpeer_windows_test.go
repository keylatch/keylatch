//go:build windows

package winpeer

import (
	"errors"
	"io"
	"os"
	"os/exec"
	"slices"
	"strconv"
	"testing"
)

func TestOpenReadsTheTokenGroups(t *testing.T) {
	p, err := Open(os.Getpid())
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	sid, err := p.SID()
	if err != nil || sid == "" {
		t.Fatalf("SID = %q, %v", sid, err)
	}
	// Everyone is enabled in every token.
	if !slices.Contains(p.Groups(), "S"+"-1-1-0") {
		t.Fatalf("groups = %v, want Everyone among them", p.Groups())
	}
}

const childEnv = "WINPEER_TEST_CHILD_EXIT"

// TestMain lets the test binary act as the child of the Alive tests: it waits
// for stdin to close, then exits with the code in childEnv.
func TestMain(m *testing.M) {
	if v := os.Getenv(childEnv); v != "" {
		code, _ := strconv.Atoi(v)
		_, _ = io.Copy(io.Discard, os.Stdin)
		os.Exit(code)
	}
	os.Exit(m.Run())
}

// startChild starts a child that runs until the returned function releases it,
// and returns an open Proc handle on it.
func startChild(t *testing.T, exit int) (*Proc, func()) {
	t.Helper()
	cmd := exec.Command(os.Args[0])
	cmd.Env = append(os.Environ(), childEnv+"="+strconv.Itoa(exit))
	in, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	p, err := Open(cmd.Process.Pid)
	if err != nil {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		t.Fatal(err)
	}
	t.Cleanup(p.Close)
	release := func() {
		_ = in.Close()
		if err := cmd.Wait(); err != nil {
			var ee *exec.ExitError
			if !errors.As(err, &ee) {
				t.Fatal(err)
			}
		}
	}
	t.Cleanup(func() { _ = cmd.Process.Kill() })
	return p, release
}

func TestAliveWhileTheProcessRuns(t *testing.T) {
	p, release := startChild(t, 0)
	defer release()
	if !p.Alive() {
		t.Fatal("a running process reported as gone")
	}
}

func TestAliveIsFalseAfterExit(t *testing.T) {
	for _, code := range []int{0, stillActive} {
		t.Run(strconv.Itoa(code), func(t *testing.T) {
			p, release := startChild(t, code)
			if !p.Alive() {
				t.Fatal("a running process reported as gone")
			}
			release()
			if p.Alive() {
				t.Fatalf("a process that exited with %d reported as alive", code)
			}
		})
	}
}
