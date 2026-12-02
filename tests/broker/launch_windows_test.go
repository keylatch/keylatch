//go:build broker && windows

package broker_test

import (
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"golang.org/x/sys/windows"

	"github.com/keylatch/keylatch/internal/brokerapi"
	"github.com/keylatch/keylatch/internal/control"
	"github.com/keylatch/keylatch/internal/llmcontext"
	"github.com/keylatch/keylatch/internal/vault"
	"github.com/keylatch/keylatch/tests/broker/brokertest"
)

// winProbe marks a run of this test binary as a probe process started by the
// test, so that an ordinary test run never calls the broker from the helpers.
var winProbe = flag.Bool("kl.probe", false, "run as a probe process of the Windows launch test")

// probeCall asks the broker for a presence proof, the request an agent must be
// refused, and prints the reply code on a line starting with label.
func probeCall(label string) {
	path, err := vault.CanonicalPath("default/test/kl-launch-windows/api_key")
	if err != nil {
		fmt.Printf("PROBE %s error=%v\n", label, err)
		return
	}
	c, err := control.NewRawClient(llmcontext.DefaultLookup)
	if err != nil {
		fmt.Printf("PROBE %s error=%v\n", label, err)
		return
	}
	resp, err := c.Call(brokerapi.Request{
		Op:     brokerapi.OpPresenceBegin,
		Target: &brokerapi.Request{Op: brokerapi.OpSecretSet, Path: path, Value: []byte("v")},
	})
	if err != nil {
		fmt.Printf("PROBE %s error=%v\n", label, err)
		return
	}
	fmt.Printf("PROBE %s code=%q\n", label, resp.Code)
}

// TestWindowsProbeCall is a probe process: one broker request.
func TestWindowsProbeCall(t *testing.T) {
	if *winProbe {
		probeCall("call")
	}
}

// TestWindowsProbeHarness is the fake harness `keylatch run --agent` starts. It asks
// the broker itself, runs a child that asks, and tries to start a child outside
// its job with CREATE_BREAKAWAY_FROM_JOB.
func TestWindowsProbeHarness(t *testing.T) {
	if !*winProbe {
		return
	}
	probeCall("harness")
	self := os.Args[0]
	out, err := exec.Command(self, "-test.run=^TestWindowsProbeCall$", "-kl.probe").CombinedOutput()
	if err != nil {
		fmt.Printf("PROBE child error=%v\n", err)
	}
	fmt.Print(strings.Replace(string(out), "PROBE call", "PROBE child", 1))

	cmd := exec.Command(self, "-test.run=^TestWindowsProbeCall$", "-kl.probe")
	cmd.SysProcAttr = &syscall.SysProcAttr{CreationFlags: windows.CREATE_BREAKAWAY_FROM_JOB}
	if out, err := cmd.CombinedOutput(); err != nil {
		fmt.Println("PROBE breakaway=refused")
	} else {
		fmt.Printf("PROBE breakaway=allowed %s\n", strings.TrimSpace(string(out)))
	}
}

func probeLine(out, label string) (string, bool) {
	for _, line := range strings.Split(strings.ReplaceAll(out, "\r", ""), "\n") {
		if rest, ok := strings.CutPrefix(strings.TrimSpace(line), "PROBE "+label+" "); ok {
			return rest, true
		}
	}
	return "", false
}

// TestWindowsLaunchedAgentIsInTheBrokersJob launches a fake harness with
// `keylatch run --agent` and asserts the broker refuses a privileged request from
// the harness and from its child, that a child cannot break away from the
// job, and that the user's own processes, and another user's, are not agents.
func TestWindowsLaunchedAgentIsInTheBrokersJob(t *testing.T) {
	b := brokertest.Setup(t)
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	dir := `C:\Users\Public\kltest`
	helper := filepath.Join(dir, "launch-probe.test.exe")
	if res := b.Privileged(t, "cmd.exe", "/c", "if not exist "+dir+" mkdir "+dir); res.Code != 0 {
		t.Fatalf("create %s: %s", dir, res.Output())
	}
	if res := b.Privileged(t, "cmd.exe", "/c", "copy", "/Y", self, helper); res.Code != 0 {
		t.Fatalf("install the helper: %s", res.Output())
	}
	probe := []string{helper, "-test.run=^TestWindowsProbeCall$", "-kl.probe"}

	// Controls: a process outside the job is a host, so the refusals asserted
	// below come from the agent rule and not from the request.
	for name, res := range map[string]brokertest.Result{
		"the user's own process": b.AsUser(t, probe[0], probe[1:]...),
		"another user":           b.AsOther(t, probe[0], probe[1:]...),
	} {
		line, ok := probeLine(res.Output(), "call")
		if !ok || strings.Contains(line, `code="`+brokerapi.CodeRefused+`"`) || strings.Contains(line, "error=") {
			t.Errorf("%s must get a reply that is not %q, got %q (seen: %v):\n%s", name, brokerapi.CodeRefused, line, ok, res.Output())
		}
	}

	keylatch := filepath.Join(os.Getenv("ProgramFiles"), "Keylatch", "keylatch.exe")
	agent := filepath.Join(dir, "claude.exe")
	if res := b.Privileged(t, "cmd.exe", "/c", "copy", "/Y", self, agent); res.Code != 0 {
		t.Fatalf("install the harness: %s", res.Output())
	}
	// run --agent finds the harness on PATH and needs a terminal; the PATH goes
	// in as an environment entry, so no command line nests another one's
	// quotes, and stdin is the console of the command's window.
	res := b.AsUserAtConsole(t, []string{"PATH=" + dir + ";" + os.Getenv("PATH")}, keylatch, "run", "--agent", "claude-code", "--", "-test.run=^TestWindowsProbeHarness$", "-kl.probe")
	t.Logf("run --agent exited %d:\n%s", res.Code, res.Output())
	if res.Code != 0 {
		// The broker logs the account it granted the session's job to.
		brokertest.LogServiceState(t)
	}

	refused := `code="` + brokerapi.CodeRefused + `"`
	for _, label := range []string{"harness", "child"} {
		line, ok := probeLine(res.Output(), label)
		if !ok {
			t.Fatalf("the %s probe did not report (run --agent exit %d):\n%s", label, res.Code, res.Output())
		}
		if !strings.Contains(line, refused) {
			t.Errorf("the %s is in the job and the broker answered %s, want %s", label, line, refused)
		}
	}
	if !strings.Contains(res.Output(), "PROBE breakaway=refused") {
		t.Errorf("a child created with CREATE_BREAKAWAY_FROM_JOB was not refused:\n%s", res.Output())
	}
}
