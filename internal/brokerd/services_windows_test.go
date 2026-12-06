//go:build windows

package brokerd

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/windows/svc/mgr"
)

func TestCheckServiceAccountNeedsItsOwnVirtualAccount(t *testing.T) {
	cfg := mgr.Config{ServiceStartName: `NT SERVICE\Probe`}
	if err := checkServiceAccount("probe", cfg); err != nil {
		t.Fatal(err)
	}
	for name, start := range map[string]string{
		"LocalSystem":            "LocalSystem",
		"a service account":      `NT AUTHORITY\LocalService`,
		"another virtual":        `NT SERVICE\Other`,
		"a person":               `.\alice`,
		"the empty account name": "",
	} {
		if err := checkServiceAccount("probe", mgr.Config{ServiceStartName: start}); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
}

func TestDescribeServiceDigestFollowsTheServiceAndItsExecutable(t *testing.T) {
	cfg := mgr.Config{ServiceStartName: `NT SERVICE\Probe`}
	const binary, sum = `"C:\App\probe.exe" -service`, "aa11"
	base := describeService("probe", cfg, binary, sum)
	if base.SID != sidOfName("probe") || base.BinaryPath != binary || base.ExecStart != binary || base.BinarySHA256 != sum || len(base.SHA256) != 64 || base.Transient || base.FragmentPath != "" {
		t.Fatalf("info = %+v", base)
	}
	if again := describeService("probe", cfg, binary, sum); again.SHA256 != base.SHA256 {
		t.Fatal("the digest is not stable")
	}
	for name, d := range map[string]UnitInfo{
		"a moved binary":        describeService("probe", cfg, `"C:\App\evil.exe"`, sum),
		"new arguments":         describeService("probe", cfg, binary+" --extra", sum),
		"replaced content":      describeService("probe", cfg, binary, "bb22"),
		"another account":       describeService("probe", mgr.Config{ServiceStartName: `NT SERVICE\Other`}, binary, sum),
		"another service named": describeService("other", cfg, binary, sum),
	} {
		if d.SHA256 == base.SHA256 {
			t.Errorf("%s left the digest alone", name)
		}
	}
}

func TestSCMInspectorRefusals(t *testing.T) {
	ctx := context.Background()
	in := scmInspector{}
	if _, err := in.Inspect(ctx, "user", 1000, "probe.service"); err == nil || !strings.Contains(err.Error(), "system scope") {
		t.Errorf("the user scope = %v", err)
	}
	for _, unit := range []string{"probe", `a\b.service`, ".service"} {
		if _, err := in.Inspect(ctx, "system", 1000, unit); err == nil {
			t.Errorf("%q was inspected", unit)
		}
	}
	if _, err := in.Inspect(ctx, "system", 1000, "keylatch-no-such-service.service"); err == nil {
		t.Error("a service that does not exist was inspected")
	}
	// EventLog ships with Windows and runs as LocalService: the manager answers,
	// and the service is refused for not being a virtual account.
	cfg, err := queryServiceConfig("EventLog")
	if err != nil {
		t.Fatalf("the manager did not describe EventLog with query access: %v", err)
	}
	if cfg.BinaryPathName == "" || cfg.ServiceStartName == "" {
		t.Fatalf("EventLog config = %+v", cfg)
	}
	if _, err := in.Inspect(ctx, "system", 1000, "EventLog.service"); err == nil || !strings.Contains(err.Error(), "virtual account") {
		t.Errorf("EventLog = %v", err)
	}
}

func TestExpandEnv(t *testing.T) {
	if got := expandEnv(`C:\App\probe.exe`); got != `C:\App\probe.exe` {
		t.Fatalf("a plain path = %q", got)
	}
	if got := expandEnv(`%SystemRoot%\system32\svchost.exe -k x`); strings.Contains(got, "%") || !strings.HasSuffix(got, `\system32\svchost.exe -k x`) {
		t.Fatalf("expanded = %q", got)
	}
}

func TestHashImagePinsTheContent(t *testing.T) {
	path := filepath.Join(t.TempDir(), "svc.exe")
	if err := os.WriteFile(path, []byte("first"), 0o600); err != nil {
		t.Fatal(err)
	}
	first, err := hashImage(path)
	if err != nil || len(first) != 64 {
		t.Fatalf("hash = %q, %v", first, err)
	}
	if again, _ := hashImage(path); again != first {
		t.Fatal("the hash is not stable")
	}
	if err := os.WriteFile(path, []byte("replaced, and longer"), 0o600); err != nil {
		t.Fatal(err)
	}
	if changed, err := hashImage(path); err != nil || changed == first {
		t.Fatalf("a replaced executable kept its hash: %q, %v", changed, err)
	}
	if _, err := hashImage(path + ".missing"); err == nil {
		t.Fatal("a missing file was hashed")
	}
}

func TestSameImageNamesTheFileNotTheSpelling(t *testing.T) {
	dir := t.TempDir()
	a, b := filepath.Join(dir, "a.exe"), filepath.Join(dir, "b.exe")
	for _, p := range []string{a, b} {
		if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	link := filepath.Join(dir, "link.exe")
	if err := os.Link(a, link); err != nil {
		t.Fatal(err)
	}
	if !sameImage(a, strings.ToUpper(a)) || !sameImage(a, `\\?\`+a) || !sameImage(a, link) {
		t.Fatal("one file under several names was told apart")
	}
	if sameImage(a, b) {
		t.Fatal("two files were taken for one")
	}
	if sameImage(a, a+".missing") || sameImage(a+".missing", a+".missing") {
		t.Fatal("a file that cannot be opened was vouched for")
	}
}

func TestCheckNotWritable(t *testing.T) {
	// System32 is writable by the trusted accounts only.
	cmd := filepath.Join(os.Getenv("SystemRoot"), "System32", "cmd.exe")
	if err := checkNotWritable(cmd); err != nil {
		t.Fatalf("cmd.exe: %v", err)
	}
	// A file Everyone may write to is refused, with the account named.
	path := filepath.Join(t.TempDir(), "svc.exe")
	if err := os.WriteFile(path, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command("icacls.exe", path, "/grant", "*S-1-1-0:(W)").CombinedOutput(); err != nil {
		t.Fatalf("icacls: %v\n%s", err, out)
	}
	if err := checkNotWritable(path); err == nil || !strings.Contains(err.Error(), "can be changed by") || !strings.Contains(err.Error(), "S-1-1-0") {
		t.Fatalf("an executable Everyone can change = %v", err)
	}
}
