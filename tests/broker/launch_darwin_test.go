//go:build broker && darwin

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
	macKeylatch  = "/usr/local/bin/keylatch"
	macCallerEnv = "KL_MAC_CALLER"
)

// TestMacCaller is the broker client the probes run: the test binary itself,
// started as the test user. It asks the broker for a presence proof, the
// request an agent must be refused, and prints the reply code. Outside a probe
// it does nothing.
func TestMacCaller(t *testing.T) {
	if os.Getenv(macCallerEnv) != "1" {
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

// macProbeScript calls the broker through the helper with a scrubbed environment
// (no ticket), so only the process's place in the tree identifies it.
const macProbeScript = `#!/bin/sh
label=$1
sleep 1
out=$(/usr/bin/env -i PATH="$PATH" HOME="$HOME" XDG_CONFIG_HOME="$XDG_CONFIG_HOME" KEYLATCH_CONFIG_DIR="$KEYLATCH_CONFIG_DIR" ` + macCallerEnv + `=1 KL_SECRET="$KL_SECRET" "$KL_HELPER_BIN" -test.run='^TestMacCaller$' 2>&1 | grep CALLER)
echo "PROBE $label: $out"
`

// macHarnessScript is the fake harness: it probes as itself, through a direct
// child, and through a double-forked grandchild whose parent is gone, so
// launchd adopted it.
const macHarnessScript = `#!/bin/sh
dir=$(dirname "$0")
rm -f "$dir/lost.out"
p=$PPID
root=no
n=0
while [ "$p" -gt 1 ] && [ $n -lt 64 ]; do
  [ "$(ps -o user= -p "$p" | tr -d ' ')" = root ] && root=yes
  p=$(ps -o ppid= -p "$p" | tr -d ' ')
  [ -z "$p" ] && break
  n=$((n+1))
done
echo "PROBE rootancestor: $root"
sh "$dir/probe.sh" harness
sh "$dir/probe.sh" child
( sh -c 'sh "$0/probe.sh" lostlineage > "$0/lost.out" 2>&1 &' "$dir" & )
i=0
while ! grep -q PROBE "$dir/lost.out" 2>/dev/null && [ $i -lt 150 ]; do sleep 0.2; i=$((i+1)); done
cat "$dir/lost.out"
`

// TestMacLaunchedAgentIsAnAgent launches a fake harness with `keylatch run --agent`
// and asserts the broker refuses a privileged request from the harness, from
// its child and from a double-forked grandchild reparented to launchd, while a
// plain process of the same user and one of another user get a reply that is
// not a refusal.
func TestMacLaunchedAgentIsAnAgent(t *testing.T) {
	b := brokertest.Setup(t)
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(b.User.Home, "kl-launch-darwin")
	helper := filepath.Join(dir, "caller.test")
	write := func(name, content string) {
		if res := b.AsUser(t, "sh", "-c", `mkdir -p "$1" && printf '%s' "$2" > "$1/$3" && chmod 755 "$1/$3"`, "sh", dir, content, name); res.Code != 0 {
			t.Fatalf("write %s: %s", name, res.Output())
		}
	}
	write("probe.sh", macProbeScript)
	write("claude", macHarnessScript)
	if res := b.Privileged(t, "install", "-m", "0755", self, helper); res.Code != 0 {
		t.Fatalf("install the helper: %s", res.Output())
	}
	secret := fmt.Sprintf("default/test/kl-launch-darwin-%d/api_key", time.Now().UnixNano())

	// Controls: processes outside the harness are not agents, so the refusals
	// asserted below come from the agent rule and not from the request.
	for name, res := range map[string]brokertest.Result{
		"the user's own process": b.AsUser(t, "/usr/bin/env", macCallerEnv+"=1", "KL_SECRET="+secret, helper, "-test.run=^TestMacCaller$"),
		"another user":           b.AsOther(t, "/usr/bin/env", macCallerEnv+"=1", "KL_SECRET="+secret, helper, "-test.run=^TestMacCaller$"),
	} {
		if got, ok := macCallerCode(res.Output()); !ok || got == brokerapi.CodeRefused {
			t.Fatalf("%s must get a reply that is not %q, got %q (reply seen: %v):\n%s", name, brokerapi.CodeRefused, got, ok, res.Output())
		}
	}

	// run --agent needs a terminal on standard input, as the Linux test does:
	// script gives the harness a pseudo-terminal.
	res := b.AsUser(t, "/usr/bin/env", "KL_SECRET="+secret, "KL_HELPER_BIN="+helper, "PATH="+dir+":/usr/bin:/bin",
		"/usr/bin/script", "-q", "/dev/null", macKeylatch, "run", "--agent", "claude-code")
	t.Logf("run --agent exited %d:\n%s", res.Code, res.Output())

	probes := map[string]string{}
	for _, line := range strings.Split(strings.ReplaceAll(res.Output(), "\r", ""), "\n") {
		// The terminal script provides may put control characters before
		// the first line, so the marker is found anywhere in the line.
		if i := strings.Index(line, "PROBE "); i >= 0 {
			rest := strings.TrimSpace(line[i+len("PROBE "):])
			label, _, _ := strings.Cut(rest, ":")
			probes[label] = rest
		}
	}
	// The test user is reached through sudo, so the launcher has a root-owned
	// ancestor the broker (its own service account) must read to record the
	// chain. The refusals below show it did.
	if got := probes["rootancestor"]; !strings.Contains(got, "yes") {
		t.Fatalf("the launcher has no root-owned ancestor, so the chain the broker reads is not the one under test: %q", got)
	}
	for _, label := range []string{"harness", "child", "lostlineage"} {
		line, ok := probes[label]
		if !ok {
			t.Fatalf("the %s probe did not report (run --agent exit %d):\n%s", label, res.Code, res.Output())
		}
		if got, ok := macCallerCode(line); !ok || got != brokerapi.CodeRefused {
			t.Errorf("the %s is an agent and the broker answered %q, want %q: %s", label, got, brokerapi.CodeRefused, line)
		}
	}

	// After the session ended nothing of the user's is an agent any more.
	after := b.AsUser(t, "/usr/bin/env", macCallerEnv+"=1", "KL_SECRET="+secret, helper, "-test.run=^TestMacCaller$")
	if got, ok := macCallerCode(after.Output()); !ok || got == brokerapi.CodeRefused {
		t.Errorf("a plain process after the session ended got %q (reply seen: %v):\n%s", got, ok, after.Output())
	}
}

// macCallerCode returns the reply code the helper printed; ok is false when it
// printed none. A successful reply has an empty code.
func macCallerCode(out string) (code string, ok bool) {
	_, rest, ok := strings.Cut(out, `CALLER code="`)
	if !ok {
		return "", false
	}
	code, _, _ = strings.Cut(rest, `"`)
	return code, true
}
