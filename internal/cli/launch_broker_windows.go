//go:build windows

package cli

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"syscall"
	"unsafe"

	"github.com/spf13/cobra"
	"golang.org/x/sys/windows"

	"github.com/keylatch/keylatch/internal/brokerapi"
	"github.com/keylatch/keylatch/internal/llmcontext"
)

// jobObjectAssignProcess is the right the broker's job object grants the
// launching user.
const jobObjectAssignProcess = 0x0001

var (
	kernel32Launch      = windows.NewLazySystemDLL("kernel32.dll")
	procOpenJobObject   = kernel32Launch.NewProc("OpenJobObjectW")
	procNtResumeProcess = windows.NewLazySystemDLL("ntdll.dll").NewProc("NtResumeProcess")
)

// launchThroughBroker registers a new agent session with the broker, which
// creates a job object for it. The harness starts suspended, joins the job and
// only then runs, so it and every process it starts are in the job from their
// first instruction and cannot leave: the job allows no breakaway. The broker
// classifies a peer as an agent when its process is in the job. The ticket the
// broker signs rides in the environment as a further signal. Ending the session
// stops every process left in the job.
func launchThroughBroker(c *cobra.Command, env llmcontext.Lookup, args []string) error {
	return runInBrokerJob(c.Context(), env, args, c.InOrStdin(), c.OutOrStdout(), c.ErrOrStderr())
}

// runInBrokerJob is launchThroughBroker without the command: the harness runs
// with the given context and standard streams.
func runInBrokerJob(ctx context.Context, env llmcontext.Lookup, args []string, stdin io.Reader, stdout, stderr io.Writer) error {
	bc, err := brokerClient(env)
	if err != nil {
		return err
	}
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return NewInternalError("launch: %v", err)
	}
	id := hex.EncodeToString(raw[:])
	resp, err := bc.Call(brokerapi.Request{Op: brokerapi.OpSessionRegister, Session: &brokerapi.SessionRequest{ID: id}})
	if err != nil {
		return withExitCodeOperation("launch", err)
	}
	if !resp.OK {
		return brokerFailure("launch", resp)
	}
	defer func() {
		_, _ = bc.Call(brokerapi.Request{Op: brokerapi.OpSessionEnd, Session: &brokerapi.SessionRequest{ID: id}})
	}()
	if resp.Session == nil || resp.Session.Job == "" {
		return NewInternalError("launch: the broker registered the session without a job object")
	}
	job, err := openAgentJob(resp.Session.Job)
	if err != nil {
		return NewInternalError("launch: %v", err)
	}
	defer func() { _ = windows.CloseHandle(job) }()

	ctx, stop := signal.NotifyContext(ctx, os.Interrupt)
	defer stop()
	child := exec.CommandContext(ctx, args[0], args[1:]...)
	child.Env = launchEnvironment(os.Environ(), resp.Session.Ticket)
	child.Stdin = stdin
	child.Stdout = stdout
	child.Stderr = stderr
	if err := startInJob(child, job); err != nil {
		return NewInternalError("launch: start agent: %v", err)
	}
	return launchCommandError(child.Wait())
}

// openAgentJob opens the job object the broker created, with the one right its
// access list grants this user.
func openAgentJob(name string) (windows.Handle, error) {
	n, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return 0, err
	}
	r, _, callErr := procOpenJobObject.Call(jobObjectAssignProcess, 0, uintptr(unsafe.Pointer(n))) //nolint:gosec // G103: a pointer converted inside the Call expression, as syscall requires
	if r == 0 {
		if errors.Is(callErr, windows.ERROR_ACCESS_DENIED) {
			// The job's access list names the account the broker identified;
			// saying which account asked shows a mismatch at once.
			if u, err := windows.GetCurrentProcessToken().GetTokenUser(); err == nil {
				return 0, fmt.Errorf("open the broker's job object %s as %s: %w", name, u.User.Sid, callErr)
			}
		}
		return 0, fmt.Errorf("open the broker's job object %s: %w", name, callErr)
	}
	return windows.Handle(r), nil
}

// startInJob starts cmd suspended, puts it in job and lets it run. A process
// that cannot join the job is killed before it executes anything.
func startInJob(cmd *exec.Cmd, job windows.Handle) error {
	cmd.SysProcAttr = &syscall.SysProcAttr{CreationFlags: windows.CREATE_SUSPENDED}
	if err := cmd.Start(); err != nil {
		return err
	}
	if err := joinAndResume(job, cmd.Process.Pid); err != nil {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		return err
	}
	return nil
}

// joinAndResume opens the suspended process pid, which cmd still holds, so the
// pid cannot have been reused.
func joinAndResume(job windows.Handle, pid int) error {
	proc, err := windows.OpenProcess(windows.PROCESS_SET_QUOTA|windows.PROCESS_TERMINATE|windows.PROCESS_SUSPEND_RESUME, false, uint32(pid)) //nolint:gosec // G115: a PID is non-negative
	if err != nil {
		return fmt.Errorf("open the agent process: %w", err)
	}
	defer func() { _ = windows.CloseHandle(proc) }()
	if err := windows.AssignProcessToJobObject(job, proc); err != nil {
		return fmt.Errorf("assign the agent to the broker's job object: %w", err)
	}
	if r, _, _ := procNtResumeProcess.Call(uintptr(proc)); r != 0 {
		return fmt.Errorf("resume the agent process: NTSTATUS %#x", r)
	}
	return nil
}
