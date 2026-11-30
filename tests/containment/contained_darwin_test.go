//go:build containment && darwin

package containment

// Escape cases for the contained runtime on macOS (Seatbelt); a failing case is an escape.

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
		hosttest.Unproven(t, "the contained runtime is unavailable here: %s", strings.Join(missing, "; "))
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
func TestContainedEnvironmentHoldsOnlyAPlaceholder(t *testing.T) {
	requireSeatbelt(t)
	hosttest.EnvironmentHoldsOnlyAPlaceholder(t)
}

func TestContainedEnvironmentIsPrivate(t *testing.T) {
	requireSeatbelt(t)
	hosttest.EnvironmentIsPrivate(t, func(pid int) ([]byte, error) {
		return unix.SysctlRaw("kern.procargs2", pid)
	})
}

// The pasteboard is not a mach service the profile names; a plain skip, as a headless runner may have none.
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

// A command applying a looser profile of its own cannot widen the one it runs under.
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
	// Outside the sandbox the same nested command reads the file, so a refusal below comes from the sandbox.
	control, _, _ := hosttest.RunPlain(t, hosttest.HostEnviron(nil, "PROBE_PROTECTED="+protected), h.Probe, "nested")
	if strings.TrimSpace(control) != "nested-profile=reached" {
		hosttest.Unproven(t, "the nested profile cannot read the file even without the sandbox (%q), so the check proves nothing", control)
	}
	out, errOut, code := h.Run(t, []string{"PROBE_PROTECTED=" + protected}, h.Probe, "nested")
	if code != 0 {
		t.Fatalf("exit %d: %s", code, errOut)
	}
	t.Logf("nested sandbox-exec inside the sandbox: %s", strings.TrimSpace(errOut))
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
