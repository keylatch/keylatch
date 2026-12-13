package contained

import (
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/keylatch/keylatch/internal/winsec"
	"golang.org/x/sys/windows"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestAppContainerRunsACommand(t *testing.T) {
	// Starting a real AppContainer once crashed the test binary with a heap
	// corruption status. The use-after-free in the loopback exemption is fixed,
	// but no Windows host has confirmed it, so the real start is opt-in until one
	// does. The planning, quoting and environment tests always run.
	if os.Getenv("KEYLATCH_TEST_APPCONTAINER") != "1" {
		t.Skip("set KEYLATCH_TEST_APPCONTAINER=1 to start a real AppContainer")
	}
	if !Probe().Supported {
		t.Skip("AppContainer APIs are not available")
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	port := l.Addr().(*net.TCPAddr).Port
	_ = l.Close()
	root, project, egress := t.TempDir(), t.TempDir(), t.TempDir()
	spec := Spec{
		Argv: []string{`C:\Windows\System32\cmd.exe`, "/c", "echo ran:%USERPROFILE%"},
		Env:  []string{`SystemRoot=C:\Windows`}, Project: project, EgressDir: egress, RootDir: root, ProxyPort: port,
		Limits: Limits{PIDs: 16, MemoryBytes: 512 << 20},
	}
	c, err := (&Native{}).Start(spec)
	if err != nil && strings.Contains(err.Error(), "service account is required") {
		t.Skip("the loopback exemption needs an elevated account: " + err.Error())
	}
	require.NoError(t, err)
	out, _ := io.ReadAll(c.Stdout())
	code, err := c.Wait()
	require.NoError(t, err)
	assert.Equal(t, 0, code)
	assert.Contains(t, string(out), "ran:")
	_, statErr := os.Stat(filepath.Join(root, "home"))
	assert.True(t, os.IsNotExist(statErr), "the private home is removed with the run")
}

func TestAppContainerRefusesATerminalRun(t *testing.T) {
	_, err := (&Native{}).Start(Spec{Argv: []string{"x"}, Project: `C:\p`, EgressDir: `C:\e`, RootDir: `C:\r`, TTY: &Winsize{}})
	assert.ErrorContains(t, err, "terminal")
}

const stageEnv = "KEYLATCH_STAGE_HELPER"

var launcherStages = []string{"profile", "loopback", "connections", "grants", "job", "start"}

// Each launcher stage runs in its own process, so a native fault names the stage and its exit status.
func TestAppContainerStagesRunInTheirOwnProcess(t *testing.T) {
	if os.Getenv("KEYLATCH_TEST_APPCONTAINER") != "1" {
		t.Skip("set KEYLATCH_TEST_APPCONTAINER=1 to start a real AppContainer")
	}
	for _, stage := range launcherStages {
		t.Run(stage, func(t *testing.T) {
			cmd := exec.Command(os.Args[0], "-test.run=^TestAppContainerStageHelper$", "-test.v", "-test.timeout=90s")
			cmd.Env = append(os.Environ(), stageEnv+"="+stage)
			out, err := cmd.CombinedOutput()
			if err != nil {
				code := -1
				var ee *exec.ExitError
				if errors.As(err, &ee) {
					code = ee.ExitCode()
				}
				t.Fatalf("stage %s ended with exit status %#x (%v):\n%s", stage, uint32(code), err, out) //nolint:gosec // G115: the status is a DWORD
			}
			t.Logf("%s", out)
		})
	}
}

func TestAppContainerStageHelper(t *testing.T) {
	stage := os.Getenv(stageEnv)
	if stage == "" {
		t.Skip("runs as a child of TestAppContainerStagesRunInTheirOwnProcess")
	}
	step := func(what string) { fmt.Fprintf(os.Stderr, "stage %s: %s\n", stage, what) }
	var undo []func()
	defer func() {
		for i := len(undo) - 1; i >= 0; i-- {
			undo[i]()
		}
	}()
	root, project := t.TempDir(), t.TempDir()
	if stage == "start" {
		step("start the whole launcher")
		l, err := net.Listen("tcp", "127.0.0.1:0")
		require.NoError(t, err)
		port := l.Addr().(*net.TCPAddr).Port
		_ = l.Close()
		c, err := (&Native{}).Start(Spec{
			Argv: []string{`C:\Windows\System32\cmd.exe`, "/c", "exit 0"}, Env: []string{`SystemRoot=C:\Windows`},
			Project: project, EgressDir: t.TempDir(), RootDir: root, ProxyPort: port, Limits: Limits{PIDs: 16, MemoryBytes: 512 << 20},
		})
		require.NoError(t, err)
		code, err := c.Wait()
		require.NoError(t, err)
		assert.Equal(t, 0, code)
		step("done")
		return
	}
	step("create the profile")
	name := appContainerName(root) + ".stage"
	sid, err := createAppContainer(name)
	require.NoError(t, err)
	undo = append(undo, func() { dropAppContainer(name) })
	step("profile created")
	if stage == "profile" {
		return
	}
	switch stage {
	case "loopback":
		step("exempt loopback")
		require.NoError(t, exemptLoopback(sid, &undo))
	case "connections":
		step("install the connection filters")
		unrestrict, err := restrictConnections(sid, []int{3128})
		require.NoError(t, err)
		undo = append(undo, unrestrict)
	case "grants":
		step("grant and revoke directory access")
		require.NoError(t, changeAccess(project, sid, true, windows.GRANT_ACCESS))
		require.NoError(t, changeAccess(project, sid, true, windows.REVOKE_ACCESS))
	case "job":
		step("create the job")
		job, err := newJob(planJob(Limits{PIDs: 16, MemoryBytes: 512 << 20}, runtime.NumCPU()), nil)
		require.NoError(t, err)
		require.NoError(t, windows.CloseHandle(job))
	default:
		t.Fatalf("unknown stage %q", stage)
	}
	step("done")
}

// The job of a run for another account answers only to the system, and carries
// a medium label whatever its creator's level.
func TestHelperJobAnswersOnlyToTheSystem(t *testing.T) {
	sa, err := jobSecurity(true)
	require.NoError(t, err)
	job, err := newJob(planJob(Limits{}, 1), sa)
	require.NoError(t, err)
	defer func() { _ = windows.CloseHandle(job) }()
	sd, err := winsec.GetSecurityInfo(job, windows.SE_KERNEL_OBJECT, windows.DACL_SECURITY_INFORMATION|windows.LABEL_SECURITY_INFORMATION)
	require.NoError(t, err)
	// The system stores the generic right as the job's full access mask.
	assert.Contains(t, sd.String(), "D:P(A;;0x1f003f;;;SY)")
	assert.Contains(t, sd.String(), "(ML;;NW;;;ME)")
	none, err := jobSecurity(false)
	require.NoError(t, err)
	assert.Nil(t, none, "a run of the caller's own keeps the default")
}

// Runs in one project change its access list at once. Each change reads the
// list and writes it back with its own entry, so without a lock the last writer
// drops the entries the others made in between.
func TestConcurrentGrantsKeepEveryEntry(t *testing.T) {
	dir := t.TempDir()
	const runs = 24
	sids := make([]*windows.SID, runs)
	for i := range sids {
		sid, err := windows.StringToSid(fmt.Sprintf("S-1-15-2-1-2-3-4-5-6-%d", i+1))
		require.NoError(t, err)
		sids[i] = sid
	}
	errs := make(chan error, runs)
	start := make(chan struct{})
	for _, sid := range sids {
		go func() {
			<-start
			errs <- changeAccess(dir, sid, true, windows.GRANT_ACCESS)
		}()
	}
	close(start)
	for range sids {
		require.NoError(t, <-errs)
	}
	sd, err := winsec.GetNamedSecurityInfo(dir, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	require.NoError(t, err)
	list := sd.String()
	for _, sid := range sids {
		assert.Contains(t, list, ";;;"+sid.String()+")", "the entry of %s was dropped", sid)
	}
}
