//go:build broker && darwin

package broker_test

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/keylatch/keylatch/internal/brokerapi"
	"github.com/keylatch/keylatch/internal/brokerd"
	"github.com/keylatch/keylatch/internal/control"
	"github.com/keylatch/keylatch/internal/llmcontext"
	"github.com/keylatch/keylatch/tests/broker/brokertest"
)

const (
	macSvcConnection = brokertest.SeededConnection
	macSvcValue      = "sk-brokertest-mac-service-value"
	// macSvcDir holds the programs the services run: root's, which is what the
	// broker demands. macSvcOut is where the services write their answers.
	macSvcDir = "/Library/KeylatchServiceProbe"
	macSvcOut = "/var/tmp/keylatch-service-probe"
	// macProbeArg makes this test binary act as a service program.
	macProbeArg     = "kl-probe"
	macScriptSuffix = ".klprobe"
	keylatchBin     = "/usr/local/bin/keylatch"
)

// A service program in this suite is this test binary copied to a directory
// only root can write. It answers before the tests start: init runs ahead of
// the test framework, so no flag and no test run is involved, and a script
// whose interpreter line names a copy of it works the same way.
//
//	kl-probe release <connection> <value>            ask for the release, print the answer
//	kl-probe serve <file> <connection> <value>       the same, into the file
//	<script>.klprobe                                 line 2 of the script holds the arguments
func init() {
	args := os.Args[1:]
	if len(args) == 1 && strings.HasSuffix(args[0], macScriptSuffix) {
		body, err := os.ReadFile(args[0])
		lines := strings.Split(string(body), "\n")
		if err != nil || len(lines) < 2 {
			os.Exit(2)
		}
		args = strings.Fields(lines[1])
	}
	if len(args) == 0 || args[0] != macProbeArg {
		return
	}
	switch {
	case len(args) == 4 && args[1] == "release":
		fmt.Println(macProbeRelease(args[2], args[3]))
	case len(args) == 5 && args[1] == "serve":
		line := macProbeRelease(args[3], args[4])
		_ = os.WriteFile(args[2]+".tmp", []byte(line+"\n"), 0o644)
		_ = os.Rename(args[2]+".tmp", args[2])
	default:
		os.Exit(2)
	}
	os.Exit(0)
}

func macProbeRelease(connection, want string) string {
	c, err := control.NewRawClient(llmcontext.DefaultLookup)
	if err != nil {
		return "PROBE release error=" + err.Error()
	}
	resp, err := c.Call(brokerapi.Request{Op: brokerapi.OpServiceRelease, Service: &brokerapi.ServiceRequest{Connection: connection, Capability: make([]byte, 32)}})
	if err != nil {
		return "PROBE release error=" + err.Error()
	}
	matches := false
	if resp.Service != nil {
		for _, e := range resp.Service.Env {
			matches = matches || string(e.Value) == want
		}
	}
	return fmt.Sprintf("PROBE release ok=%v code=%q value_matches=%v", resp.OK, resp.Code, matches)
}

// sudoRun runs a command as root with standard input, for the account
// management the CLI does through sudo.
type sudoRun struct{}

func (sudoRun) Run(ctx context.Context, stdin []byte, name string, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, "sudo", append([]string{"-n", name}, args...)...)
	if stdin != nil {
		cmd.Stdin = bytes.NewReader(stdin)
	}
	out, err := cmd.CombinedOutput()
	if err != nil {
		return out, fmt.Errorf("%s: %w: %s", name, err, strings.TrimSpace(string(out)))
	}
	return out, nil
}

type macSvc struct {
	name    string // <name>.service
	program string
	out     string
}

func (s macSvc) unit() string  { return s.name + ".service" }
func (s macSvc) label() string { return brokerd.MacServiceLabel(s.name) }
func (s macSvc) plist() string { return "/Library/LaunchDaemons/" + s.label() + ".plist" }

// arguments is what the service runs after its program.
func (s macSvc) arguments() []string {
	return []string{macProbeArg, "serve", s.out, macSvcConnection, macSvcValue}
}

func newMacSvc(name, program string) macSvc {
	return macSvc{name: name, program: program, out: filepath.Join(macSvcOut, name+".out")}
}

// installMacProbes puts this test binary in a root-owned directory under the
// names the services use, and makes the directory their answers go to.
func installMacProbes(t *testing.T, b *brokertest.Broker, names ...string) {
	t.Helper()
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range [][]string{
		{"install", "-d", "-m", "755", "-o", "root", "-g", "wheel", macSvcDir},
		{"install", "-d", "-m", "1777", "-o", "root", "-g", "wheel", macSvcOut},
	} {
		if res := b.Privileged(t, c[0], c[1:]...); res.Code != 0 {
			t.Fatalf("%v: %s", c, res.Output())
		}
	}
	t.Cleanup(func() {
		_ = b.Privileged(t, "rm", "-rf", macSvcDir, macSvcOut)
	})
	for _, n := range names {
		if res := b.Privileged(t, "install", "-m", "755", "-o", "root", "-g", "wheel", self, filepath.Join(macSvcDir, n)); res.Code != 0 {
			t.Fatalf("install %s: %s", n, res.Output())
		}
	}
}

// allowSudo lets the suite's user change the system the way an administrator
// running `sudo keylatch broker service add` does, for the length of the test.
func allowSudo(t *testing.T, b *brokertest.Broker) {
	t.Helper()
	const file = "/etc/sudoers.d/keylatch-service-test"
	line := b.User.Name + " ALL=(root) NOPASSWD: ALL"
	if res := b.Privileged(t, "sh", "-c", `mkdir -p /etc/sudoers.d && printf '%s\n' "$1" > "$2" && chmod 440 "$2"`, "sh", line, file); res.Code != 0 {
		t.Fatalf("allow sudo for %s: %s", b.User.Name, res.Output())
	}
	t.Cleanup(func() { _ = b.Privileged(t, "rm", "-f", file) })
}

func (s macSvc) enroll(t *testing.T, b *brokertest.Broker) brokertest.Result {
	t.Helper()
	args := []string{"broker", "service", "add", macSvcConnection, "--unit", s.unit(), "--", s.program}
	return b.AsUser(t, keylatchBin, append(args, s.arguments()...)...)
}

// answer returns the line the service wrote about its request, waiting for it.
func (s macSvc) answer(t *testing.T) string {
	t.Helper()
	deadline := time.Now().Add(45 * time.Second)
	for time.Now().Before(deadline) {
		if out, err := os.ReadFile(s.out); err == nil {
			return strings.TrimSpace(string(out))
		}
		time.Sleep(250 * time.Millisecond)
	}
	t.Fatalf("service %s wrote no answer in 45 seconds", s.name)
	return ""
}

// restart runs the service again and returns its new answer.
func (s macSvc) restart(t *testing.T, b *brokertest.Broker) string {
	t.Helper()
	// The answer of the previous run must go, or it would be read as this
	// run's; the directory is root's.
	if res := b.Privileged(t, "rm", "-f", s.out); res.Code != 0 {
		t.Fatalf("remove the previous answer of %s: %s", s.name, res.Output())
	}
	if res := b.Privileged(t, "launchctl", "kickstart", "-k", "system/"+s.label()); res.Code != 0 {
		t.Fatalf("start %s: %s", s.name, res.Output())
	}
	return s.answer(t)
}

func released(line string) bool {
	return strings.Contains(line, "ok=true") && strings.Contains(line, "value_matches=true")
}

func refused(line string) bool {
	return strings.Contains(line, "ok=false") && !strings.Contains(line, "value_matches=true")
}

func gone(t *testing.T, b *brokertest.Broker, s macSvc) {
	t.Helper()
	account := brokerd.MacServiceAccount(s.name)
	if res := b.Privileged(t, "dscl", ".", "-read", "/Users/"+account, "UniqueID"); res.Code == 0 {
		t.Errorf("the account %s remains:\n%s", account, res.Output())
	}
	if res := b.Privileged(t, "stat", s.plist()); res.Code == 0 {
		t.Errorf("%s remains", s.plist())
	}
	if res := b.Privileged(t, "launchctl", "print", "system/"+s.label()); res.Code == 0 {
		t.Errorf("the job %s is still loaded", s.label())
	}
}

// TestMacServiceCredentials enrolls services of this test binary under their
// own hidden accounts and checks who is released the connection: the enrolled
// service, and nobody else. The user's own process and another service's
// account are refused, and so are a re-signed program and an edited script.
// Revoking a service, and removing every service, delete its account and
// LaunchDaemon.
func TestMacServiceCredentials(t *testing.T) {
	b := brokertest.Setup(t)
	b.RequirePresence(t)
	installMacProbes(t, b, "probe-a", "probe-b", "probe-c", "probe-interp")
	allowSudo(t, b)

	b.SeedUserStore(t, macSvcValue)
	b.WritePolicy(t, macSvcConnection, `{"schema_version":2,"connection":"`+macSvcConnection+`","default":"deny","callers":{"host":{"allow":true,"runtimes":["gateway"]},"human":{"allow":true},"agent":"deny","service":"deny"}}`)
	if res := b.Adopt(t); res.Code != 0 {
		t.Fatalf("broker adopt exited %d:\n%s", res.Code, res.Output())
	}

	all := brokerd.MacServices{Run: sudoRun{}, Root: "/"}
	t.Cleanup(func() { runServiceUninstall(t, b) })

	a := newMacSvc("klsvcmaca", filepath.Join(macSvcDir, "probe-a"))
	stranger := newMacSvc("klsvcmacb", filepath.Join(macSvcDir, "probe-b"))
	resigned := newMacSvc("klsvcmacc", filepath.Join(macSvcDir, "probe-c"))
	script := newMacSvc("klsvcmacd", filepath.Join(macSvcDir, "job"+macScriptSuffix))
	scriptBody := "#!" + filepath.Join(macSvcDir, "probe-interp") + "\n" + strings.Join([]string{macProbeArg, "serve", script.out, macSvcConnection, macSvcValue}, " ") + "\n"
	if res := b.Privileged(t, "sh", "-c", `printf '%s' "$1" > "$2" && chmod 755 "$2"`, "sh", scriptBody, script.program); res.Code != 0 {
		t.Fatalf("write the script: %s", res.Output())
	}

	t.Run("enrolling creates the account and the LaunchDaemon", func(t *testing.T) {
		res := a.enroll(t, b)
		if res.Code != 0 || !strings.Contains(res.Output(), "runs as _kl_svc_klsvcmaca") {
			t.Fatalf("enroll exited %d:\n%s", res.Code, res.Output())
		}
		if !strings.Contains(res.Output(), "pin: ") {
			t.Fatalf("enroll did not say how the program is pinned:\n%s", res.Output())
		}
		if out := b.Privileged(t, "dscl", ".", "-read", "/Users/_kl_svc_klsvcmaca", "UniqueID"); out.Code != 0 {
			t.Fatalf("no account: %s", out.Output())
		}
		if out := b.Privileged(t, "stat", "-f", "%Lp %Su", a.plist()); out.Code != 0 || strings.TrimSpace(out.Stdout) != "644 root" {
			t.Fatalf("the property list is %q (exit %d), want mode 644 owned by root", strings.TrimSpace(out.Stdout), out.Code)
		}
		if body := b.Privileged(t, "cat", a.plist()); !strings.Contains(body.Stdout, "<string>_kl_svc_klsvcmaca</string>") {
			t.Fatalf("the property list does not name the account:\n%s", body.Output())
		}
	})
	t.Run("the enrolled service gets the credential", func(t *testing.T) {
		if line := a.answer(t); !released(line) {
			t.Fatalf("release to the enrolled service: %s", line)
		}
	})
	t.Run("a process of the user is refused", func(t *testing.T) {
		res := b.AsUser(t, a.program, macProbeArg, "release", macSvcConnection, macSvcValue)
		if !refused(res.Output()) {
			t.Fatalf("a process of the user: %s", res.Output())
		}
	})
	t.Run("another service's account is refused", func(t *testing.T) {
		if err := stranger.create(t, all); err != nil {
			t.Fatal(err)
		}
		if line := stranger.answer(t); !refused(line) {
			t.Fatalf("a service that was not enrolled: %s", line)
		}
	})
	t.Run("a program anyone can replace is not enrolled", func(t *testing.T) {
		loose := newMacSvc("klsvcmace", "/var/tmp/keylatch-loose-probe")
		self, _ := os.Executable()
		if res := b.Privileged(t, "install", "-m", "755", "-o", "root", "-g", "wheel", self, loose.program); res.Code != 0 {
			t.Fatal(res.Output())
		}
		t.Cleanup(func() { _ = b.Privileged(t, "rm", "-f", loose.program) })
		if res := loose.enroll(t, b); res.Code == 0 {
			t.Fatalf("a program in a directory anyone can write was enrolled:\n%s", res.Output())
		}
		gone(t, b, loose)
	})
	t.Run("a re-signed program is refused", func(t *testing.T) {
		if res := resigned.enroll(t, b); res.Code != 0 {
			t.Fatalf("enroll exited %d:\n%s", res.Code, res.Output())
		}
		if line := resigned.answer(t); !released(line) {
			t.Fatalf("release before the program changed: %s", line)
		}
		if res := b.Privileged(t, "codesign", "--force", "-s", "-", "-i", "dev.keylatch.probe.changed", resigned.program); res.Code != 0 {
			t.Fatalf("re-sign: %s", res.Output())
		}
		if line := resigned.restart(t, b); !refused(line) {
			t.Fatalf("a re-signed program: %s", line)
		}
		if list := b.AsUser(t, keylatchBin, "broker", "service", "list"); !strings.Contains(list.Output(), "klsvcmacc.service") || !strings.Contains(list.Output(), "CHANGED") {
			t.Fatalf("service list does not report the change:\n%s", list.Output())
		}
	})
	t.Run("an edited script is refused", func(t *testing.T) {
		args := []string{"broker", "service", "add", macSvcConnection, "--unit", script.unit(), "--", script.program}
		if res := b.AsUser(t, keylatchBin, args...); res.Code != 0 || !strings.Contains(res.Output(), "SHA-256 of the script") {
			t.Fatalf("enroll exited %d:\n%s", res.Code, res.Output())
		}
		if line := script.answer(t); !released(line) {
			t.Fatalf("release before the script changed: %s", line)
		}
		if res := b.Privileged(t, "sh", "-c", `printf '%s\n' '# edited' >> "$1"`, "sh", script.program); res.Code != 0 {
			t.Fatalf("edit the script: %s", res.Output())
		}
		if line := script.restart(t, b); !refused(line) {
			t.Fatalf("an edited script: %s", line)
		}
	})
	t.Run("service list shows the enrolled services", func(t *testing.T) {
		list := b.AsUser(t, keylatchBin, "broker", "service", "list")
		for _, want := range []string{"klsvcmaca.service", "klsvcmacc.service", "klsvcmacd.service"} {
			if list.Code != 0 || !strings.Contains(list.Output(), want) {
				t.Fatalf("service list exited %d without %s:\n%s", list.Code, want, list.Output())
			}
		}
		if strings.Contains(list.Output(), "klsvcmacb") {
			t.Fatalf("a service nobody enrolled is listed:\n%s", list.Output())
		}
	})
	t.Run("revoking removes the account and the LaunchDaemon", func(t *testing.T) {
		res := b.AsUser(t, keylatchBin, "broker", "service", "remove", macSvcConnection, "--unit", a.unit())
		if res.Code != 0 || !strings.Contains(res.Output(), "removed its LaunchDaemon and the account _kl_svc_klsvcmaca") {
			t.Fatalf("revoke exited %d:\n%s", res.Code, res.Output())
		}
		gone(t, b, a)
	})
	t.Run("removing every service removes every account", func(t *testing.T) {
		runServiceUninstall(t, b)
		for _, s := range []macSvc{stranger, resigned, script} {
			gone(t, b, s)
		}
	})
}

// runServiceUninstall runs, as root, what the uninstall does to remove every
// service account, property list and job: this test binary again, as root, to run
// the product's own Go code.
func runServiceUninstall(t *testing.T, b *brokertest.Broker) {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	res := b.Privileged(t, "/usr/bin/env", "KEYLATCH_TEST_SERVICE_UNINSTALL=1", exe, "-test.run=^TestServiceUninstallAsRoot$")
	t.Logf("the service uninstall printed:\n%s", res.Output())
	if res.Code != 0 {
		t.Errorf("the service uninstall exited %d:\n%s", res.Code, res.Output())
	}
}

// TestServiceUninstallAsRoot is the part of runServiceUninstall that runs as
// root; on its own it does nothing.
func TestServiceUninstallAsRoot(t *testing.T) {
	if os.Getenv("KEYLATCH_TEST_SERVICE_UNINSTALL") != "1" {
		t.Skip("run by runServiceUninstall, as root")
	}
	if err := brokerd.RemoveMacServices(context.Background(), brokerd.ExecRunner{}, "/", os.Stdout); err != nil {
		t.Fatalf("remove the services: %v", err)
	}
}

// create makes a service the broker was not asked to enroll and starts it.
func (s macSvc) create(t *testing.T, svc brokerd.MacServices) error {
	t.Helper()
	ctx := context.Background()
	if err := svc.Create(ctx, s.name, append([]string{s.program}, s.arguments()...), false); err != nil {
		return err
	}
	return svc.Load(ctx, s.name)
}
