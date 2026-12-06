//go:build broker && linux

package broker_test

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/keylatch/keylatch/internal/brokerapi"
	"github.com/keylatch/keylatch/internal/control"
	"github.com/keylatch/keylatch/internal/llmcontext"
	"github.com/keylatch/keylatch/internal/vault"
	"github.com/keylatch/keylatch/tests/broker/brokertest"
)

const (
	linuxKeylatch = "/usr/bin/keylatch"
	callerHelper  = "KL_CALLER_HELPER"
)

// probeScript runs inside the agent scope. It moves itself into another
// cgroup the user manager delegates (the common ancestor user@<uid>.service is
// writable by the user), waits for its parent to be gone when it was
// double-forked, then calls the broker with a scrubbed environment (no ticket,
// no signals) through the helper below.
const probeScript = `#!/bin/sh
label=$1
before=$(cut -d: -f3 /proc/self/cgroup)
root=/sys/fs/cgroup${before%%/app.slice/*}
moved=no
for t in "$root/init.scope" "$root/app.slice" "$root"; do
  if echo $$ > "$t/cgroup.procs" 2>/dev/null; then moved=yes; break; fi
done
after=$(cut -d: -f3 /proc/self/cgroup)
sleep 1
out=$(/usr/bin/env -i PATH="$PATH" HOME="$HOME" XDG_CONFIG_HOME="$XDG_CONFIG_HOME" KEYLATCH_CONFIG_DIR="$KEYLATCH_CONFIG_DIR" ` + callerHelper + `=1 KL_SECRET="$KL_SECRET" "$KL_HELPER_BIN" -test.run='^TestBrokerCallerHelper$' 2>&1 | grep CALLER)
echo "PROBE $label moved=$moved from=$before to=$after: $out"
`

// harnessScript is the fake harness: one process that moves itself out of its
// scope, and one double-forked child that does the same after its parent is gone.
const harnessScript = `#!/bin/sh
dir=$(dirname "$0")
sh "$dir/probe.sh" escaped
( setsid sh "$dir/probe.sh" lostlineage > "$dir/lost.out" 2>&1 & )
i=0
while ! grep -q PROBE "$dir/lost.out" 2>/dev/null && [ $i -lt 150 ]; do sleep 0.2; i=$((i+1)); done
cat "$dir/lost.out"
`

// TestBrokerCallerHelper is the broker client the probes run: the test binary
// itself, started as the test user. It asks the broker for a presence proof and
// prints the structured reply code. Outside a probe it does nothing.
func TestBrokerCallerHelper(t *testing.T) {
	if os.Getenv(callerHelper) != "1" {
		return
	}
	path, err := vault.CanonicalPath(os.Getenv("KL_SECRET"))
	if err != nil {
		t.Fatal(err)
	}
	c, err := control.NewRawClient(llmcontext.DefaultLookup)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := c.Call(brokerapi.Request{
		Op:     brokerapi.OpPresenceBegin,
		Target: &brokerapi.Request{Op: brokerapi.OpSecretSet, Path: path, Value: []byte("v")},
	})
	if err != nil {
		t.Fatal(err)
	}
	fmt.Printf("CALLER code=%q\n", resp.Code)
}

// TestLinuxLaunchedAgentCannotLeaveItsScope launches a fake harness with
// `keylatch run --agent`, lets a process in it move itself to another cgroup, and
// asserts the broker still treats it as an agent, as it does a double-forked
// child whose parent is gone.
func TestLinuxLaunchedAgentCannotLeaveItsScope(t *testing.T) {
	b := brokertest.Setup(t)
	for _, tool := range []string{"/usr/bin/systemd-run", "/usr/bin/script"} {
		if _, err := os.Stat(tool); err != nil {
			t.Fatalf("%s is required (run --agent needs the user's systemd manager and a terminal): %v", tool, err)
		}
	}
	uid := strings.TrimSpace(b.AsUser(t, "id", "-u").Stdout)
	if res := b.Privileged(t, "loginctl", "enable-linger", b.User.Name); res.Code != 0 {
		t.Fatalf("cannot start the user's systemd manager: %s", res.Output())
	}
	runtimeDir := "/run/user/" + uid
	deadline := time.Now().Add(30 * time.Second)
	for b.Privileged(t, "test", "-S", runtimeDir+"/bus").Code != 0 {
		if time.Now().After(deadline) {
			t.Fatal("the user's systemd manager did not come up")
		}
		time.Sleep(500 * time.Millisecond)
	}

	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(b.User.Home, "kl-scope-escape")
	helper := filepath.Join(dir, "caller.test")
	write := func(name, content string) {
		if res := b.AsUser(t, "sh", "-c", `mkdir -p "$1" && printf '%s' "$2" > "$1/$3" && chmod 755 "$1/$3"`, "sh", dir, content, name); res.Code != 0 {
			t.Fatalf("write %s: %s", name, res.Output())
		}
	}
	write("probe.sh", probeScript)
	write("claude", harnessScript)
	if res := b.Privileged(t, "install", "-m", "0755", self, helper); res.Code != 0 {
		t.Fatalf("install the helper: %s", res.Output())
	}
	b.AsUser(t, "rm", "-f", filepath.Join(dir, "lost.out"))
	secret := fmt.Sprintf("default/test/kl-scope-escape-%d/api_key", time.Now().UnixNano())

	// Control: a plain process of the same user is not an agent, so the refusal
	// asserted below comes from the agent rule and not from the request.
	plain := b.AsUser(t, "/usr/bin/env", callerHelper+"=1", "KL_SECRET="+secret, helper, "-test.run=^TestBrokerCallerHelper$")
	if got, ok := callerCode(plain.Output()); !ok || got == brokerapi.CodeRefused {
		t.Fatalf("a plain process must get a reply that is not %q, got %q (reply seen: %v):\n%s", brokerapi.CodeRefused, got, ok, plain.Output())
	}

	// run --agent starts the harness it finds on PATH, from a terminal: the
	// fake harness is named claude and script supplies the terminal.
	cmd := linuxKeylatch + " run --agent claude-code"
	res := b.AsUser(t, "/usr/bin/env",
		"XDG_RUNTIME_DIR="+runtimeDir, "DBUS_SESSION_BUS_ADDRESS=unix:path="+runtimeDir+"/bus", "PATH="+dir+":/usr/bin:/bin",
		"KL_SECRET="+secret, "KL_HELPER_BIN="+helper,
		"script", "-qec", cmd, "/dev/null")
	out := strings.ReplaceAll(res.Output(), "\r", "")
	t.Logf("run --agent exited %d:\n%s", res.Code, out)

	probes := map[string]string{}
	for _, line := range strings.Split(out, "\n") {
		if rest, ok := strings.CutPrefix(strings.TrimSpace(line), "PROBE "); ok {
			label, _, _ := strings.Cut(rest, " ")
			probes[label] = rest
		}
	}
	for _, label := range []string{"escaped", "lostlineage"} {
		line, ok := probes[label]
		if !ok {
			t.Fatalf("the %s probe did not report (run --agent exit %d):\n%s", label, res.Code, out)
		}
		if !strings.Contains(line, "moved=yes") {
			t.Fatalf("the %s probe could not move itself to another cgroup, so there is no escape to test: %s", label, line)
		}
		if got, ok := callerCode(line); !ok || got != brokerapi.CodeRefused {
			t.Errorf("the %s process left its scope and the broker answered %q, want %q: %s", label, got, brokerapi.CodeRefused, line)
		}
	}
}

// callerCode returns the reply code the helper printed; ok is false when it
// printed none. A successful reply has an empty code.
func callerCode(out string) (code string, ok bool) {
	_, rest, ok := strings.Cut(out, `CALLER code="`)
	if !ok {
		return "", false
	}
	code, _, _ = strings.Cut(rest, `"`)
	return code, true
}
