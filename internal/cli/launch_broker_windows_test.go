//go:build windows

package cli

import (
	"bufio"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"testing"
	"unsafe"

	"github.com/stretchr/testify/require"
	"golang.org/x/sys/windows"

	"github.com/keylatch/keylatch/internal/brokerd"
)

const brokerJobHelperEnv = "KEYLATCH_BROKER_JOB_HELPER"

// TestBrokerJobHelper is the harness started inside the job: it reports that it
// ran, waits for the test to check its job, then tries to start a child outside
// the job.
func TestBrokerJobHelper(t *testing.T) {
	if os.Getenv(brokerJobHelperEnv) != "1" {
		return
	}
	os.Stdout.WriteString("RAN\n")
	_, _ = bufio.NewReader(os.Stdin).ReadString('\n')
	child := exec.Command("ping", "-n", "30", "127.0.0.1")
	child.SysProcAttr = &syscall.SysProcAttr{CreationFlags: windows.CREATE_BREAKAWAY_FROM_JOB}
	if err := child.Start(); err != nil {
		os.Stdout.WriteString("BREAKAWAY=refused\n")
		return
	}
	_ = child.Process.Kill()
	_ = child.Wait()
	os.Stdout.WriteString("BREAKAWAY=allowed\n")
}

func TestStartInJobRunsTheHarnessInsideTheJob(t *testing.T) {
	job, err := windows.CreateJobObject(nil, nil)
	require.NoError(t, err)
	defer func() { _ = windows.CloseHandle(job) }()
	info := windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION{
		BasicLimitInformation: windows.JOBOBJECT_BASIC_LIMIT_INFORMATION{LimitFlags: windows.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE},
	}
	_, err = windows.SetInformationJobObject(job, windows.JobObjectExtendedLimitInformation, uintptr(unsafe.Pointer(&info)), uint32(unsafe.Sizeof(info)))
	require.NoError(t, err)

	cmd := exec.Command(os.Args[0], "-test.run=^TestBrokerJobHelper$")
	cmd.Env = append(os.Environ(), brokerJobHelperEnv+"=1")
	stdin, err := cmd.StdinPipe()
	require.NoError(t, err)
	out, err := cmd.StdoutPipe()
	require.NoError(t, err)
	require.NoError(t, startInJob(cmd, job))

	lines := bufio.NewScanner(out)
	require.True(t, lines.Scan(), "the harness never ran after it joined the job")
	require.Equal(t, "RAN", lines.Text())

	proc, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(cmd.Process.Pid))
	require.NoError(t, err)
	in, err := brokerd.IsProcessInJob(proc, job)
	_ = windows.CloseHandle(proc)
	require.NoError(t, err)
	require.True(t, in, "the harness is not in the job")

	_, err = stdin.Write([]byte("go\n"))
	require.NoError(t, err)
	var rest strings.Builder
	for lines.Scan() {
		rest.WriteString(lines.Text() + "\n")
	}
	require.NoError(t, cmd.Wait())
	require.Contains(t, rest.String(), "BREAKAWAY=refused")
}

func TestStartInJobKillsAProcessThatCannotJoin(t *testing.T) {
	cmd := exec.Command(os.Args[0], "-test.run=^TestBrokerJobHelper$")
	require.Error(t, startInJob(cmd, 0), "an invalid job handle must stop the harness before it runs")
}
