//go:build windows

package brokerd

import (
	"bufio"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/keylatch/keylatch/internal/winsec"
	"golang.org/x/sys/windows"

	"github.com/keylatch/keylatch/internal/winpeer"
)

func TestAgentJobSDDLGrantsTheUserOnlyAssign(t *testing.T) {
	got := agentJobSDDL("S-1-5-80-1", "S-1-5-21-1-2-3-1001")
	want := "O:S-1-5-80-1D:P(A;;GA;;;SY)(A;;GA;;;S-1-5-80-1)(A;;0x1;;;S-1-5-21-1-2-3-1001)S:(ML;;NW;;;ME)"
	if got != want {
		t.Fatalf("sddl = %s, want %s", got, want)
	}
}

func TestAgentJobIsOwnedByTheService(t *testing.T) {
	job := testJob(t)
	sd, err := winsec.GetSecurityInfo(job, windows.SE_KERNEL_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatal(err)
	}
	owner, _, err := sd.Owner()
	if err != nil {
		t.Fatal(err)
	}
	self, err := winpeer.Self()
	if err != nil {
		t.Fatal(err)
	}
	if owner.String() != self {
		t.Fatalf("owner = %s, want the creating account %s", owner, self)
	}
	dacl, _, err := sd.DACL()
	if err != nil || dacl == nil {
		t.Fatalf("no DACL: %v", err)
	}
	if !strings.Contains(sd.String(), "D:P") {
		t.Fatalf("the DACL inherits: %s", sd.String())
	}
}

// The job carries a medium label whatever the creator's integrity level, so a
// user's medium process may assign to it and a low one may not.
func TestAgentJobIsLabelledMedium(t *testing.T) {
	job := testJob(t)
	sd, err := winsec.GetSecurityInfo(job, windows.SE_KERNEL_OBJECT, windows.LABEL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatal(err)
	}
	if got := sd.String(); !strings.Contains(got, "(ML;;NW;;;ME)") {
		t.Fatalf("label = %s, want a medium no-write-up label", got)
	}
}

func uniqueJobName(t *testing.T) string {
	t.Helper()
	return `Local\keylatch-test-` + strconv.FormatInt(time.Now().UnixNano(), 16)
}

func testJob(t *testing.T) windows.Handle {
	t.Helper()
	sid, err := winpeer.Self()
	if err != nil {
		t.Fatal(err)
	}
	job, err := newAgentJob(uniqueJobName(t), sid)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = windows.CloseHandle(job) })
	return job
}

// sleeper starts a long-running process and kills it when the test ends.
func sleeper(t *testing.T) *exec.Cmd {
	t.Helper()
	cmd := exec.Command("ping", "-n", "120", "127.0.0.1")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
	return cmd
}

func assignToJob(t *testing.T, job windows.Handle, pid int) {
	t.Helper()
	proc, err := windows.OpenProcess(windows.PROCESS_SET_QUOTA|windows.PROCESS_TERMINATE, false, uint32(pid))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = windows.CloseHandle(proc) }()
	if err := windows.AssignProcessToJobObject(job, proc); err != nil {
		t.Fatal(err)
	}
}

func inJob(t *testing.T, job windows.Handle, pid int) bool {
	t.Helper()
	proc, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(pid))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = windows.CloseHandle(proc) }()
	in, err := IsProcessInJob(proc, job)
	if err != nil {
		t.Fatal(err)
	}
	return in
}

func TestIsProcessInJob(t *testing.T) {
	job := testJob(t)
	member, outsider := sleeper(t), sleeper(t)
	assignToJob(t, job, member.Process.Pid)
	if !inJob(t, job, member.Process.Pid) {
		t.Error("a process assigned to the job must be in it")
	}
	if inJob(t, job, outsider.Process.Pid) {
		t.Error("a process outside the job must not be in it")
	}
	if inJob(t, job, os.Getpid()) {
		t.Error("the test process is not in the job")
	}
}

func TestNewAgentJobRefusesAnExistingName(t *testing.T) {
	sid, err := winpeer.Self()
	if err != nil {
		t.Fatal(err)
	}
	name := uniqueJobName(t)
	first, err := newAgentJob(name, sid)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = windows.CloseHandle(first) }()
	if second, err := newAgentJob(name, sid); err == nil {
		_ = windows.CloseHandle(second)
		t.Fatal("a second job with the same name must be refused")
	}
}

const jobHelperEnv = "KL_JOB_HELPER"

// TestJobBreakawayHelper is the process that runs inside the job: once told to
// go, it tries to start a child outside the job and reports what happened.
func TestJobBreakawayHelper(t *testing.T) {
	if os.Getenv(jobHelperEnv) != "1" {
		return
	}
	_, _ = bufio.NewReader(os.Stdin).ReadString('\n')
	cmd := exec.Command("ping", "-n", "30", "127.0.0.1")
	cmd.SysProcAttr = &syscall.SysProcAttr{CreationFlags: windows.CREATE_BREAKAWAY_FROM_JOB}
	if err := cmd.Start(); err != nil {
		os.Stdout.WriteString("BREAKAWAY=refused\n")
		return
	}
	_ = cmd.Process.Kill()
	_ = cmd.Wait()
	os.Stdout.WriteString("BREAKAWAY=allowed\n")
}

func TestAgentJobAllowsNoBreakaway(t *testing.T) {
	job := testJob(t)
	cmd := exec.Command(os.Args[0], "-test.run=^TestJobBreakawayHelper$")
	cmd.Env = append(os.Environ(), jobHelperEnv+"=1")
	in, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	var out strings.Builder
	cmd.Stdout = &out
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	assignToJob(t, job, cmd.Process.Pid)
	if _, err := in.Write([]byte("go\n")); err != nil {
		t.Fatal(err)
	}
	_ = in.Close()
	if err := cmd.Wait(); err != nil {
		t.Fatalf("helper: %v\n%s", err, out.String())
	}
	if !strings.Contains(out.String(), "BREAKAWAY=refused") {
		t.Fatalf("a process in the job started a child outside it:\n%s", out.String())
	}
}
