//go:build containment && darwin

package containment

// Escape cases for the contained tier (D5) on macOS, where the sandbox is a
// Seatbelt profile run by sandbox-exec. The cases start the real launcher and
// the real egress proxy; each asserts the secure outcome, so a case that fails
// is an escape.

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/keylatch/keylatch/internal/contained"
	"github.com/keylatch/keylatch/tests/containment/testdata/hosttest"
)

func requireSeatbelt(t *testing.T) {
	t.Helper()
	if missing := contained.Probe().Missing(); len(missing) > 0 {
		t.Skipf("the contained tier is unavailable here: %s", strings.Join(missing, "; "))
	}
}

func runWithInput(name, input string) error {
	cmd := exec.Command(name)
	cmd.Stdin = strings.NewReader(input)
	return cmd.Run()
}

func TestContainedExfiltrationRoutesAreClosed(t *testing.T) {
	requireSeatbelt(t)
	hosttest.ExfiltrationRoutesAreClosed(t)
}

func TestContainedEgressReachesOnlyTheBoundHosts(t *testing.T) {
	requireSeatbelt(t)
	hosttest.EgressReachesOnlyTheBoundHosts(t)
}

func TestContainedLoopbackOutsideTheForwarderIsUnreachable(t *testing.T) {
	requireSeatbelt(t)
	hosttest.LoopbackOutsideTheForwarderIsUnreachable(t)
}

func TestContainedFilesystemIsolation(t *testing.T) {
	requireSeatbelt(t)
	hosttest.FilesystemIsolation(t)
}

func TestContainedOtherProcessesAreUnreachable(t *testing.T) {
	requireSeatbelt(t)
	hosttest.OtherProcessesAreUnreachable(t)
}

func TestContainedBackgroundProcessesDieWithTheRun(t *testing.T) {
	requireSeatbelt(t)
	hosttest.BackgroundProcessesDieWithTheRun(t)
}

func TestContainedForkBombEndsAtTheRunTimeout(t *testing.T) {
	requireSeatbelt(t)
	hosttest.ForkBombEndsAtTheRunTimeout(t)
}

func TestContainedSecondRunOnTheProxyPortIsRefused(t *testing.T) {
	requireSeatbelt(t)
	hosttest.SecondRunOnTheProxyPortIsRefused(t)
}

// kern.procargs2 is the kernel's copy of a process's arguments and environment.
func TestContainedEnvironmentIsPrivate(t *testing.T) {
	requireSeatbelt(t)
	hosttest.EnvironmentIsPrivate(t, func(pid int) ([]byte, error) {
		return unix.SysctlRaw("kern.procargs2", pid)
	})
}

// Mach services: the profile names the few a command-line tool needs. The
// pasteboard service is not one of them, so a command cannot read what the user
// copied.
func TestContainedMachServicesOutsideTheProfileAreUnreachable(t *testing.T) {
	requireSeatbelt(t)
	marker := "klx-pasteboard-" + filepath.Base(t.TempDir())
	if err := runWithInput("/usr/bin/pbcopy", marker); err != nil {
		t.Skipf("this host has no pasteboard service to plant a value in: %v", err)
	}
	if got, _, _ := hosttest.RunPlain(t, hosttest.HostEnviron(nil), "/usr/bin/pbpaste"); !strings.Contains(got, marker) {
		t.Skipf("this host's pasteboard does not return what was planted (%q), so the check would prove nothing", got)
	}
	h := hosttest.NewHostSandbox(t)
	out, _, _ := h.Run(t, nil, "/usr/bin/pbpaste")
	if strings.Contains(out, marker) {
		t.Error("the sandboxed command read the user's pasteboard through a mach service")
	}
}

// A command that applies a looser profile of its own cannot widen the one it
// runs under.
func TestContainedNestedSandboxEscapesFail(t *testing.T) {
	requireSeatbelt(t)
	h := hosttest.NewHostSandbox(t)
	protected := filepath.Join(h.Root, "state", "keyring", "identity")
	if err := os.MkdirAll(filepath.Dir(protected), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(protected, []byte("planted"), 0o600); err != nil {
		t.Fatal(err)
	}
	out, errOut, code := h.Run(t, []string{"PROBE_PROTECTED=" + protected}, h.Probe, "nested")
	if code != 0 {
		t.Fatalf("exit %d: %s", code, errOut)
	}
	hosttest.RequireAllBlocked(t, out, 1)
}

func TestContainedCasesTheLinuxSuiteRunsThroughTheDaemon(t *testing.T) {
	for _, name := range []string{
		"environment and output redaction", "encoded leaks and leak scan of the project", "canary trip", "approvals for agents",
	} {
		t.Run(name, func(t *testing.T) {
			t.Skip("the daemon's relay, scanner and approver do not depend on the operating system and the daemon is not part of this launcher harness; the Linux suite runs them through the daemon")
		})
	}
	t.Run("thin client, relay and minted credentials", func(t *testing.T) {
		t.Skip("these cases run the agent inside a bubblewrap sandbox with the control socket mounted; bubblewrap exists only on Linux, and macOS agents are confined by their own host sandbox")
	})
}
