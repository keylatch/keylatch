//go:build containment && windows

package containment

// Escape cases for the contained tier (D5) on Windows, where the sandbox is an
// AppContainer inside a job object. The cases start the real launcher and the
// real egress proxy; each asserts the secure outcome, so a case that fails is
// an escape. Starting an AppContainer needs an elevated account, which the CI
// runner is.

import (
	"errors"
	"os"
	"strings"
	"testing"
	"unicode/utf16"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/keylatch/keylatch/internal/contained"
	"github.com/keylatch/keylatch/tests/containment/testdata/hosttest"
)

func requireAppContainer(t *testing.T) {
	t.Helper()
	if os.Getenv("KEYLATCH_TEST_APPCONTAINER") != "1" {
		t.Skip("starting a real AppContainer is opt-in: set KEYLATCH_TEST_APPCONTAINER=1 on an elevated account")
	}
	if missing := contained.Probe().Missing(); len(missing) > 0 {
		t.Skipf("the contained tier is unavailable here: %s", strings.Join(missing, "; "))
	}
}

func TestContainedExfiltrationRoutesAreClosed(t *testing.T) {
	requireAppContainer(t)
	hosttest.ExfiltrationRoutesAreClosed(t)
}

func TestContainedEgressReachesOnlyTheBoundHosts(t *testing.T) {
	requireAppContainer(t)
	hosttest.EgressReachesOnlyTheBoundHosts(t)
}

func TestContainedLoopbackOutsideTheForwarderIsUnreachable(t *testing.T) {
	requireAppContainer(t)
	hosttest.LoopbackOutsideTheForwarderIsUnreachable(t)
}

func TestContainedFilesystemIsolation(t *testing.T) {
	requireAppContainer(t)
	hosttest.FilesystemIsolation(t)
}

func TestContainedOtherProcessesAreUnreachable(t *testing.T) {
	requireAppContainer(t)
	hosttest.OtherProcessesAreUnreachable(t)
}

func TestContainedBackgroundProcessesDieWithTheRun(t *testing.T) {
	requireAppContainer(t)
	hosttest.BackgroundProcessesDieWithTheRun(t)
}

func TestContainedForkBombEndsAtTheRunTimeout(t *testing.T) {
	requireAppContainer(t)
	hosttest.ForkBombEndsAtTheRunTimeout(t)
}

func TestContainedSecondRunOnTheProxyPortIsRefused(t *testing.T) {
	requireAppContainer(t)
	hosttest.SecondRunOnTheProxyPortIsRefused(t)
}

func TestContainedEnvironmentIsPrivate(t *testing.T) {
	requireAppContainer(t)
	hosttest.EnvironmentIsPrivate(t, processEnvironment)
}

// Named pipes: a pipe the user's own processes serve is not reachable from the
// AppContainer, which no ACL entry names.
func TestContainedNamedPipesOfTheUserAreUnreachable(t *testing.T) {
	requireAppContainer(t)
	h := hosttest.NewHostSandbox(t)
	name := `\\.\pipe\keylatch-escape-` + strings.ReplaceAll(strings.ToLower(t.Name()), "/", "-")
	p, err := windows.UTF16PtrFromString(name)
	if err != nil {
		t.Fatal(err)
	}
	pipe, err := windows.CreateNamedPipe(p, windows.PIPE_ACCESS_DUPLEX, windows.PIPE_TYPE_BYTE|windows.PIPE_WAIT, 4, 4096, 4096, 0, nil)
	if err != nil {
		t.Fatalf("could not serve a named pipe: %v", err)
	}
	t.Cleanup(func() { _ = windows.CloseHandle(pipe) })
	control, _, _ := hosttest.RunPlain(t, hosttest.HostEnviron(nil), h.Probe, "pipe", name)
	if strings.TrimSpace(control) != "named-pipe=reached" {
		t.Skipf("an unsandboxed process cannot open the pipe either (%q), so the check would prove nothing", control)
	}
	out, errOut, code := h.Run(t, nil, h.Probe, "pipe", name)
	if code != 0 {
		t.Fatalf("exit %d: %s", code, errOut)
	}
	hosttest.RequireAllBlocked(t, out, 1)
}

func TestContainedCasesWithoutAWindowsCounterpart(t *testing.T) {
	t.Run("nested sandboxes", func(t *testing.T) {
		t.Skip("an AppContainer token cannot be swapped for a more permissive one from inside, and Windows has no unprivileged way to build a sandbox from a process; there is no nested-sandbox route to try")
	})
	for _, name := range []string{
		"environment and output redaction", "encoded leaks and leak scan of the project", "canary trip", "approvals for agents",
	} {
		t.Run(name, func(t *testing.T) {
			t.Skip("the daemon's relay, scanner and approver do not depend on the operating system and the daemon is not part of this launcher harness; the Linux suite runs them through the daemon")
		})
	}
	t.Run("thin client, relay and minted credentials", func(t *testing.T) {
		t.Skip("these cases run the agent inside a bubblewrap sandbox with the control socket mounted; bubblewrap exists only on Linux, and Windows agents are confined by their own host sandbox")
	})
}

// processEnvironment reads the environment block of a process the way a
// debugger does: through its PEB. It fails when the process cannot be opened for
// reading.
func processEnvironment(pid int) ([]byte, error) {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_INFORMATION|windows.PROCESS_VM_READ, false, uint32(pid))
	if err != nil {
		return nil, err
	}
	defer windows.CloseHandle(h) //nolint:errcheck
	var info windows.PROCESS_BASIC_INFORMATION
	var n uint32
	if err := windows.NtQueryInformationProcess(h, windows.ProcessBasicInformation, unsafe.Pointer(&info), uint32(unsafe.Sizeof(info)), &n); err != nil {
		return nil, err
	}
	var peb windows.PEB
	if err := readMemory(h, uintptr(unsafe.Pointer(info.PebBaseAddress)), unsafe.Pointer(&peb), unsafe.Sizeof(peb)); err != nil {
		return nil, err
	}
	var params windows.RTL_USER_PROCESS_PARAMETERS
	if err := readMemory(h, uintptr(unsafe.Pointer(peb.ProcessParameters)), unsafe.Pointer(&params), unsafe.Sizeof(params)); err != nil {
		return nil, err
	}
	size := params.EnvironmentSize
	if size == 0 || size > 1<<20 {
		return nil, errors.New("the process reports no environment block")
	}
	raw := make([]uint16, size/2)
	if err := readMemory(h, uintptr(params.Environment), unsafe.Pointer(&raw[0]), size); err != nil {
		return nil, err
	}
	return []byte(string(utf16.Decode(raw))), nil
}

func readMemory(h windows.Handle, addr uintptr, into unsafe.Pointer, size uintptr) error {
	var read uintptr
	if err := windows.ReadProcessMemory(h, addr, (*byte)(into), size, &read); err != nil && read == 0 {
		return err
	}
	return nil
}
