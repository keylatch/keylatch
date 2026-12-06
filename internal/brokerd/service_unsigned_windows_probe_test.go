//go:build windows

package brokerd

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

// This probe settles whether an unsigned executable installs and runs as a
// Windows service under its own virtual account, and whether that account can
// check a password with LogonUserW (the check the service makes for the
// secure-desktop password prompt). The executable is this test binary, which
// carries no Authenticode signature. It never runs unless asked, and needs an
// administrator shell:
//
//	KEYLATCH_PRESENCE_PROBE=1 go test ./internal/brokerd -run UnsignedService -v

const (
	probeServiceName = "klprobe"
	probeAccount     = "klprobeuser"
)

func probeDir() string { return filepath.Join(os.Getenv("ProgramData"), "keylatch-probe") }

type probeHandler struct{}

func (probeHandler) Execute(_ []string, req <-chan svc.ChangeRequest, st chan<- svc.Status) (bool, uint32) {
	st <- svc.Status{State: svc.StartPending}
	_ = os.WriteFile(filepath.Join(probeDir(), "result.txt"), []byte(serviceFacts()), 0o600)
	st <- svc.Status{State: svc.Running, Accepts: svc.AcceptStop}
	for c := range req {
		switch c.Cmd {
		case svc.Interrogate:
			st <- c.CurrentStatus
		case svc.Stop, svc.Shutdown:
			st <- svc.Status{State: svc.StopPending}
			return false, 0
		}
	}
	return false, 0
}

// serviceFacts runs inside the service: who the process is, and whether
// LogonUserW accepts the throwaway account's password and refuses a wrong one.
func serviceFacts() string {
	var b strings.Builder
	if u, err := windows.GetCurrentProcessToken().GetTokenUser(); err == nil {
		acct, dom, _, _ := u.User.Sid.LookupAccount("")
		fmt.Fprintf(&b, "account=%s\\%s sid=%s\n", dom, acct, u.User.Sid.String())
	}
	cred, err := os.ReadFile(filepath.Join(probeDir(), "logon.txt"))
	if err != nil {
		fmt.Fprintf(&b, "logon_error=%v\n", err)
		return b.String()
	}
	pass := strings.TrimSpace(string(cred))
	fmt.Fprintf(&b, "logon_right=%v\n", logon(probeAccount, pass))
	fmt.Fprintf(&b, "logon_wrong=%v\n", logon(probeAccount, pass+"x"))
	return b.String()
}

func logon(user, password string) error {
	u, _ := windows.UTF16PtrFromString(user)
	d, _ := windows.UTF16PtrFromString(".")
	p, _ := windows.UTF16PtrFromString(password)
	var tok windows.Handle
	r, _, err := windows.NewLazySystemDLL("advapi32.dll").NewProc("LogonUserW").Call(uintptr(unsafe.Pointer(u)), uintptr(unsafe.Pointer(d)),
		uintptr(unsafe.Pointer(p)), 3, 0, uintptr(unsafe.Pointer(&tok)))
	if r == 0 {
		return err
	}
	_ = windows.CloseHandle(tok)
	return nil
}

// TestUnsignedServiceHost is the service entry point the SCM starts. Outside
// the service manager it does nothing.
func TestUnsignedServiceHost(t *testing.T) {
	if is, err := svc.IsWindowsService(); err != nil || !is {
		t.Skip("This runs only as the service the unsigned-service probe installs.")
	}
	if err := svc.Run(probeServiceName, probeHandler{}); err != nil {
		t.Fatal(err)
	}
}

func TestUnsignedServiceRunsAsVirtualAccount(t *testing.T) {
	if os.Getenv("KEYLATCH_PRESENCE_PROBE") == "" {
		t.Skip("Presence probe is off; set KEYLATCH_PRESENCE_PROBE=1 to check that an unsigned service runs under its own account.")
	}
	m, err := mgr.Connect()
	if err != nil {
		t.Skipf("The unsigned-service probe needs an administrator shell to install a service: %v", err)
	}
	defer m.Disconnect()

	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	dir := probeDir()
	if err := os.MkdirAll(dir, 0o755); err != nil { //nolint:gosec // the service account must reach the copy
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	exe := filepath.Join(dir, "probe.exe")
	b, err := os.ReadFile(self)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(exe, b, 0o755); err != nil { //nolint:gosec // see above
		t.Fatal(err)
	}

	password := fmt.Sprintf("Kl-%d-Aa1-probe", time.Now().UnixNano())
	if out, err := exec.Command("net", "user", probeAccount, password, "/add").CombinedOutput(); err != nil {
		t.Skipf("The unsigned-service probe could not create its throwaway account: %v: %s", err, out)
	}
	t.Cleanup(func() { _ = exec.Command("net", "user", probeAccount, "/delete").Run() })
	if err := os.WriteFile(filepath.Join(dir, "logon.txt"), []byte(password), 0o600); err != nil {
		t.Fatal(err)
	}

	s, err := m.CreateService(probeServiceName, exe, mgr.Config{
		StartType:        mgr.StartManual,
		ServiceStartName: `NT SERVICE\` + probeServiceName,
	}, "-test.run=^TestUnsignedServiceHost$")
	if err != nil {
		t.Fatalf("an unsigned executable could not be installed as a service: %v", err)
	}
	t.Cleanup(func() {
		_, _ = s.Control(svc.Stop)
		_ = s.Delete()
		_ = s.Close()
	})
	if out, err := exec.Command("icacls", dir, "/grant", `NT SERVICE\`+probeServiceName+`:(OI)(CI)M`).CombinedOutput(); err != nil {
		t.Fatalf("granting the service account its folder failed: %v: %s", err, out)
	}
	if err := s.Start(); err != nil {
		t.Fatalf("the unsigned service did not start: %v", err)
	}
	deadline := time.Now().Add(30 * time.Second)
	for {
		st, err := s.Query()
		if err == nil && st.State == svc.Running {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("the unsigned service did not reach the running state: %+v %v", st, err)
		}
		time.Sleep(250 * time.Millisecond)
	}
	var res []byte
	for end := time.Now().Add(10 * time.Second); time.Now().Before(end); time.Sleep(250 * time.Millisecond) {
		if res, err = os.ReadFile(filepath.Join(dir, "result.txt")); err == nil {
			break
		}
	}
	got := string(res)
	t.Logf("service reported:\n%s", got)

	if !strings.Contains(strings.ToLower(got), `nt service\`+probeServiceName) {
		t.Errorf("the service did not run as its virtual account: %q", got)
	}
	if !strings.Contains(got, "logon_right=<nil>") {
		t.Errorf("the service account could not verify a correct password: %q", got)
	}
	if strings.Contains(got, "logon_wrong=<nil>") || !strings.Contains(got, "logon_wrong=") {
		t.Errorf("the service account accepted a wrong password: %q", got)
	}
	sig, _ := exec.Command("powershell", "-NoProfile", "-Command", "(Get-AuthenticodeSignature '"+exe+"').Status").Output() //nolint:gosec // test-owned path
	t.Logf("signature status of the service executable: %s", strings.TrimSpace(string(sig)))
}
