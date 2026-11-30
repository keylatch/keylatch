//go:build broker && windows

package broker_test

import (
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/windows/svc"

	"github.com/keylatch/keylatch/internal/brokerapi"
	"github.com/keylatch/keylatch/internal/brokerd"
	"github.com/keylatch/keylatch/internal/control"
	"github.com/keylatch/keylatch/internal/llmcontext"
	"github.com/keylatch/keylatch/tests/broker/brokertest"
)

const (
	svcConnection = "klsvcwin"
	svcValue      = "sk-brokertest-service-value"
)

// TestServiceProbe is the probe the service test starts: this test binary,
// copied where a virtual account can run it. It does nothing in an ordinary
// run. With arguments after "--" it asks the broker for one thing and reports
// the answer on one line starting with PROBE, on standard output, and in the
// file named by serve when it runs as a service.
//
//	enroll <connection> <unit>   enroll a service (needs a presence proof)
//	revoke <connection> <unit>   revoke it
//	release <connection> <value> ask for the release of the connection
//	serve <file> <connection> <value>  the same, from a service, into the file
func TestServiceProbe(t *testing.T) {
	args := flag.Args()
	if len(args) == 0 {
		return
	}
	switch args[0] {
	case "enroll", "revoke":
		fmt.Println(probeManage(args[0], args[1], args[2]))
	case "release":
		fmt.Println(probeRelease(args[1], args[2]))
	case "serve":
		if err := svc.Run("klsvcprobe", probeService{run: func() {
			line := probeRelease(args[2], args[3])
			_ = os.WriteFile(args[1]+".tmp", []byte(line+"\n"), 0o644)
			_ = os.Rename(args[1]+".tmp", args[1])
		}}); err != nil {
			t.Fatalf("run as a service: %v", err)
		}
	}
}

type probeService struct{ run func() }

func (p probeService) Execute(_ []string, _ <-chan svc.ChangeRequest, s chan<- svc.Status) (bool, uint32) {
	s <- svc.Status{State: svc.StartPending}
	s <- svc.Status{State: svc.Running, Accepts: svc.AcceptStop}
	p.run()
	return false, 0
}

func probeRelease(connection, want string) string {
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

func probeManage(op, connection, unit string) string {
	c, err := control.NewRawClient(llmcontext.DefaultLookup)
	if err != nil {
		return "PROBE " + op + " error=" + err.Error()
	}
	req := brokerapi.Request{Op: brokerapi.OpServiceEnroll, Service: &brokerapi.ServiceRequest{Connection: connection, Units: []string{unit}, Scope: "system"}}
	if op == "revoke" {
		req = brokerapi.Request{Op: brokerapi.OpServiceRevoke, Service: &brokerapi.ServiceRequest{Connection: connection, Unit: unit}}
	}
	proven, err := brokerd.Prove(c, req)
	if err != nil {
		return "PROBE " + op + " error=" + err.Error()
	}
	resp, err := c.Call(proven)
	if err != nil {
		return "PROBE " + op + " error=" + err.Error()
	}
	return fmt.Sprintf("PROBE %s ok=%v code=%q", op, resp.OK, resp.Code)
}

// TestWindowsServiceCredentials installs two services of this test binary under
// their own virtual accounts (NT SERVICE\<name>), enrolls one for a connection
// held by the broker and checks who is released the value: the enrolled
// service, and nobody else. Another process of the same user and the other
// service are refused, and so is the enrolled service once it is revoked.
//
// Enrolling a service needs a presence proof. Where the harness has no way to
// give one, which is the case on Windows today, RequirePresence skips this test
// and the unit tests in internal/brokerd carry the proof of the binding.
func TestWindowsServiceCredentials(t *testing.T) {
	b := brokertest.Setup(t)
	b.RequirePresence(t)

	dir := filepath.Join(os.Getenv("ProgramData"), "keylatch-service-probe")
	probe := filepath.Join(dir, "probe.exe")
	installProbe(t, b, dir, probe)

	b.SeedUserStore(t, svcConnection, svcValue, "api.service-test.example", "")
	b.WritePolicy(t, svcConnection, `{"schema_version":2,"connection":"`+svcConnection+`","default":"deny","callers":{"host":{"allow":true,"runtimes":["gateway"]},"human":{"allow":true},"agent":"deny","service":"deny"}}`)
	if res := b.Adopt(t); res.Code != 0 {
		t.Fatalf("broker adopt exited %d:\n%s", res.Code, res.Output())
	}

	enrolled := createProbeService(t, b, outDir(dir), probe, "klsvcwina")
	stranger := createProbeService(t, b, outDir(dir), probe, "klsvcwinb")
	// A service whose executable sits where anyone can replace it.
	writable := filepath.Join(outDir(dir), "writable.exe")
	copyProbe(t, writable)
	loose := createProbeService(t, b, outDir(dir), writable, "klsvcwinc")

	run := func(args ...string) string {
		t.Helper()
		res := b.AsUser(t, probe, append([]string{"-test.run=^TestServiceProbe$", "--"}, args...)...)
		return res.Output()
	}
	if out := run("enroll", svcConnection, enrolled.name+".service"); !strings.Contains(out, "ok=true") {
		t.Fatalf("enroll: %s", out)
	}

	t.Run("a service in a directory anyone can write is not enrolled", func(t *testing.T) {
		if out := run("enroll", svcConnection, loose.name+".service"); strings.Contains(out, "ok=true") {
			t.Fatalf("a service whose executable anyone can replace was enrolled: %s", out)
		}
	})
	t.Run("the enrolled service gets its release", func(t *testing.T) {
		if out := enrolled.release(t, b); !strings.Contains(out, "ok=true") || !strings.Contains(out, "value_matches=true") {
			t.Fatalf("release to the enrolled service: %s", out)
		}
	})
	t.Run("another process of the same user is refused", func(t *testing.T) {
		out := run("release", svcConnection, svcValue)
		if !strings.Contains(out, "ok=false") || strings.Contains(out, "value_matches=true") {
			t.Fatalf("a process of the user was not refused: %s", out)
		}
	})
	t.Run("another service is refused", func(t *testing.T) {
		out := stranger.release(t, b)
		if !strings.Contains(out, "ok=false") || strings.Contains(out, "value_matches=true") {
			t.Fatalf("a service that was not enrolled was not refused: %s", out)
		}
	})
	t.Run("a revoked service is refused", func(t *testing.T) {
		if out := run("revoke", svcConnection, enrolled.name+".service"); !strings.Contains(out, "ok=true") {
			t.Fatalf("revoke: %s", out)
		}
		out := enrolled.release(t, b)
		if !strings.Contains(out, "ok=false") || strings.Contains(out, "value_matches=true") {
			t.Fatalf("a revoked service was not refused: %s", out)
		}
	})
}

type probeSvc struct {
	name string
	out  string
}

// installProbe copies this test binary to dir, which every account can read and
// run but only SYSTEM and the Administrators can change, as the broker demands
// of an enrolled service's directory, and removes it with the test. The
// services write their answers to the directory next to it.
func installProbe(t *testing.T, b *brokertest.Broker, dir, probe string) {
	t.Helper()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	if res := b.Privileged(t, "icacls.exe", dir, "/inheritance:r", "/grant:r", "*S-1-5-18:(OI)(CI)F", "*S-1-5-32-544:(OI)(CI)F", "*S-1-5-32-545:(OI)(CI)RX"); res.Code != 0 {
		t.Fatalf("restrict %s: %s", dir, res.Output())
	}
	copyProbe(t, probe)
	if err := os.MkdirAll(outDir(dir), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(outDir(dir)) })
}

func outDir(dir string) string { return dir + "-out" }

// copyProbe writes this test binary to path.
func copyProbe(t *testing.T, path string) {
	t.Helper()
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	src, err := os.Open(self)
	if err != nil {
		t.Fatal(err)
	}
	defer src.Close()
	dst, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o755)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.Copy(dst, src); err != nil {
		_ = dst.Close()
		t.Fatal(err)
	}
	if err := dst.Close(); err != nil {
		t.Fatal(err)
	}
}

// createProbeService registers a service running the probe exe as
// NT SERVICE\name, with the right to write its answer into the output directory.
func createProbeService(t *testing.T, b *brokertest.Broker, out, probe, name string) probeSvc {
	t.Helper()
	dir := out
	s := probeSvc{name: name, out: filepath.Join(out, name+".out")}
	_ = b.Privileged(t, "sc.exe", "delete", name)
	cmd := fmt.Sprintf("%s -test.run=^TestServiceProbe$ -- serve %s %s %s", probe, s.out, svcConnection, svcValue)
	if res := b.Privileged(t, "sc.exe", "create", name, "binPath=", cmd, "obj=", `NT SERVICE\`+name, "start=", "demand"); res.Code != 0 {
		t.Fatalf("create service %s: %s", name, res.Output())
	}
	t.Cleanup(func() {
		_ = b.Privileged(t, "sc.exe", "stop", name)
		_ = b.Privileged(t, "sc.exe", "delete", name)
	})
	if res := b.Privileged(t, "icacls.exe", dir, "/grant", `NT SERVICE\`+name+`:(OI)(CI)M`); res.Code != 0 {
		t.Fatalf("let %s write to %s: %s", name, dir, res.Output())
	}
	return s
}

// release starts the service and returns the line it wrote about its request.
func (s probeSvc) release(t *testing.T, b *brokertest.Broker) string {
	t.Helper()
	_ = os.Remove(s.out)
	if res := b.Privileged(t, "sc.exe", "start", s.name); res.Code != 0 {
		t.Fatalf("start %s: %s", s.name, res.Output())
	}
	deadline := time.Now().Add(30 * time.Second)
	for time.Now().Before(deadline) {
		if out, err := os.ReadFile(s.out); err == nil {
			return strings.TrimSpace(string(out))
		}
		time.Sleep(250 * time.Millisecond)
	}
	t.Fatalf("service %s wrote no answer in 30 seconds", s.name)
	return ""
}
