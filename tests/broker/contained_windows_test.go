//go:build broker && windows

package broker_test

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/keylatch/keylatch/tests/broker/brokertest"
)

// tokenIsAppContainer is the TokenIsAppContainer information class.
const tokenIsAppContainer = 29

// sandboxToken is what a process of a contained run says about itself.
type sandboxToken struct {
	pid          uint32
	user         string
	appContainer bool
}

// enableDebugPrivilege lets this elevated test process open the sandbox's
// processes, whose security descriptor names only the user, the system and the
// sandbox itself, and returns what switches it off again.
func enableDebugPrivilege(t *testing.T) func() {
	t.Helper()
	var tok windows.Token
	if err := windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_ADJUST_PRIVILEGES|windows.TOKEN_QUERY, &tok); err != nil {
		t.Fatalf("open the test process's token: %v", err)
	}
	var luid windows.LUID
	if err := windows.LookupPrivilegeValue(nil, windows.StringToUTF16Ptr("SeDebugPrivilege"), &luid); err != nil {
		t.Fatalf("look up SeDebugPrivilege: %v", err)
	}
	set := func(attrs uint32) {
		p := windows.Tokenprivileges{PrivilegeCount: 1, Privileges: [1]windows.LUIDAndAttributes{{Luid: luid, Attributes: attrs}}}
		if err := windows.AdjustTokenPrivileges(tok, false, &p, uint32(unsafe.Sizeof(p)), nil, nil); err != nil {
			t.Fatalf("adjust SeDebugPrivilege: %v", err)
		}
	}
	set(windows.SE_PRIVILEGE_ENABLED)
	return func() { set(0); _ = tok.Close() }
}

// findSandboxProcess waits for the process of the contained run: the one whose
// image is the probe in the project.
func findSandboxProcess(t *testing.T, image string) sandboxToken {
	t.Helper()
	for deadline := time.Now().Add(60 * time.Second); time.Now().Before(deadline); time.Sleep(250 * time.Millisecond) {
		snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
		if err != nil {
			t.Fatalf("list the processes: %v", err)
		}
		var e windows.ProcessEntry32
		e.Size = uint32(unsafe.Sizeof(e))
		for err = windows.Process32First(snap, &e); err == nil; err = windows.Process32Next(snap, &e) {
			if !strings.EqualFold(windows.UTF16ToString(e.ExeFile[:]), filepath.Base(image)) {
				continue
			}
			if st, ok := inspectProcess(e.ProcessID, image); ok {
				_ = windows.CloseHandle(snap)
				return st
			}
		}
		_ = windows.CloseHandle(snap)
	}
	t.Fatalf("the contained run's process %s did not appear", image)
	return sandboxToken{}
}

func inspectProcess(pid uint32, image string) (sandboxToken, bool) {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return sandboxToken{}, false
	}
	defer func() { _ = windows.CloseHandle(h) }()
	buf := make([]uint16, windows.MAX_LONG_PATH)
	n := uint32(len(buf))
	if err := windows.QueryFullProcessImageName(h, 0, &buf[0], &n); err != nil || !strings.EqualFold(windows.UTF16ToString(buf[:n]), image) {
		return sandboxToken{}, false
	}
	var tok windows.Token
	if err := windows.OpenProcessToken(h, windows.TOKEN_QUERY, &tok); err != nil {
		return sandboxToken{}, false
	}
	defer func() { _ = tok.Close() }()
	u, err := tok.GetTokenUser()
	if err != nil {
		return sandboxToken{}, false
	}
	var isAC, ret uint32
	if err := windows.GetTokenInformation(tok, tokenIsAppContainer, (*byte)(unsafe.Pointer(&isAC)), uint32(unsafe.Sizeof(isAC)), &ret); err != nil {
		return sandboxToken{}, false
	}
	return sandboxToken{pid: pid, user: u.User.Sid.String(), appContainer: isAC != 0}, true
}

func accountSID(t *testing.T, name string) string {
	t.Helper()
	sid, _, _, err := windows.LookupSID("", name)
	if err != nil {
		t.Fatalf("look up %s: %v", name, err)
	}
	return sid.String()
}

// TestPlatformsWindowsContainedRunsAsTheCaller starts a contained run through
// the installed broker and checks who it runs as and what reaches it. The
// sandbox helper starts the AppContainer with the token of the user's own
// command, so the sandbox's process belongs to the user, not to the broker's
// virtual account or the system, and other accounts, and the user's other
// processes, cannot open it.
func TestPlatformsWindowsContainedRunsAsTheCaller(t *testing.T) {
	b := brokertest.Setup(t)
	project, probe, value := containedFixture(t, b)
	user := accountSID(t, b.User.Name)
	defer enableDebugPrivilege(t)()
	env := []string{"PROBE_EXPAND=1"}

	// Files made before the run, by the user, so they are the user's own: the
	// sandbox is granted what already exists in the project, not only what is made
	// after the grant.
	if res := b.AsUserIn(t, project, nil, "powershell", "-NoProfile", "-NonInteractive", "-Command",
		"Set-Content -Path pre.txt -Value before; New-Item -ItemType Directory -Path sub | Out-Null; Set-Content -Path sub/inner.txt -Value inner"); res.Code != 0 {
		t.Fatalf("make the project's files: %s", res.Output())
	}
	wait := b.RunContainedAsync(project, env, brokertest.SeededConnection, probe, "sleep", "60")
	run := findSandboxProcess(t, probe)

	t.Run("the process is the user's, in an AppContainer", func(t *testing.T) {
		if run.user != user {
			t.Errorf("the sandbox runs as %s, not the user's %s", run.user, user)
		}
		if !run.appContainer {
			t.Error("the sandbox's process is not in an AppContainer")
		}
		for _, bad := range []string{"S-1-5-18", "S-1-5-19", "S-1-5-20"} {
			if run.user == bad {
				t.Errorf("the sandbox runs as the system account %s", bad)
			}
		}
		if strings.HasPrefix(run.user, "S-1-5-80-") {
			t.Errorf("the sandbox runs as a service account %s", run.user)
		}
	})

	pid := strconv.FormatUint(uint64(run.pid), 10)
	t.Run("another account cannot open it", func(t *testing.T) {
		shared := filepath.Join(`C:\Users\Public`, "klother-"+pid)
		if err := os.MkdirAll(shared, 0o755); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.RemoveAll(shared) })
		staged := filepath.Join(shared, "probe.exe")
		body, err := os.ReadFile(probe)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(staged, body, 0o755); err != nil { //nolint:gosec // G306: the other account must run it
			t.Fatal(err)
		}
		out := b.AsOther(t, staged, "ptrace", pid)
		if !strings.Contains(out.Stdout, "open-read-memory=blocked") || strings.Contains(out.Stdout, "=reached") {
			t.Errorf("another account reached the sandbox's process:\n%s", out.Output())
		}
	})

	t.Run("the user's own processes cannot read or end it", func(t *testing.T) {
		// The control: the probe, run by the user, reaches a plain process of the
		// same account, so the refusal below is the sandbox's and not a probe that
		// cannot open anything.
		script := "$p = Start-Process -PassThru -WindowStyle Hidden -FilePath '" + probe + "' -ArgumentList 'sleep','30'; " +
			"try { & '" + probe + "' ptrace $p.Id } finally { Stop-Process -Id $p.Id -Force }"
		if own := b.AsUserIn(t, project, nil, "powershell", "-NoProfile", "-NonInteractive", "-Command", script); !strings.Contains(own.Stdout, "open-read-memory=reached") {
			t.Fatalf("the user's own probe cannot open a plain process of its own, so the refusal proves nothing:\n%s", own.Output())
		}
		out := b.AsUserIn(t, project, nil, probe, "ptrace", pid)
		if !strings.Contains(out.Stdout, "open-read-memory=blocked") || strings.Contains(out.Stdout, "=reached") {
			t.Errorf("a process of the user reached the sandbox's process:\n%s", out.Output())
		}
	})

	if res, err := wait(); err != nil {
		t.Fatalf("the run could not start: %v", err)
	} else if res.Code != 0 {
		t.Fatalf("the run exited %d:\n%s", res.Code, strings.ReplaceAll(res.Output(), value, "<value>"))
	}

	t.Run("what the project held before the run is readable, and nothing keeps the sandbox's access after", func(t *testing.T) {
		for _, rel := range []string{"pre.txt", `sub\inner.txt`} {
			res := b.RunContained(t, project, env, brokertest.SeededConnection, probe, "read", filepath.Join(project, rel))
			if !strings.Contains(res.Stdout, "read=reached") {
				t.Errorf("the sandbox could not read %s, which was in the project before the run:\n%s", rel, res.Output())
			}
		}
		// The run is over: no file or directory of the project still names an
		// AppContainer (an account whose SID starts S-1-15-2-).
		acl := b.AsUserIn(t, project, nil, "icacls", project, "/t", "/c")
		if strings.Contains(acl.Output(), "S-1-15-2-") {
			t.Errorf("an access list in the project still names an AppContainer:\n%s", acl.Output())
		}
	})

	t.Run("the broker's state is not in the sandbox", func(t *testing.T) {
		state := filepath.Join(os.Getenv("ProgramData"), "keylatch")
		// The project lists, the control for a route being open at all.
		if res := b.RunContained(t, project, env, brokertest.SeededConnection, probe, "list", project); !strings.Contains(res.Stdout, "list=reached") {
			t.Fatalf("the sandbox could not list its project:\n%s", res.Output())
		}
		res := b.RunContained(t, project, env, brokertest.SeededConnection, probe, "list", state)
		if !strings.Contains(res.Stdout, "list=blocked") {
			t.Fatalf("the sandbox could list the broker's state:\n%s", res.Output())
		}
	})
}
