//go:build !windows

package control

import (
	"bytes"
	"context"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/keylatch/keylatch/internal/audit"
)

const storeEnvScript = `#!/bin/sh
echo "fd:$KEYLATCH_BROKER_STORE_FD name:$KEYLATCH_BROKER_STORE_NAME agent:$KEYLATCH_AGENT_SESSION"
if [ -n "$KEYLATCH_BROKER_STORE_FD" ]; then
  printf '{"op":"get","path":"default/ai/demo/api_key"}\n' >&3
  read -r reply <&3
  echo "read:ok"
fi
`

type namedExecSource struct{ execSource }

func (namedExecSource) BackendName() string { return "file" }

// actionLog keeps every event it is given.
type actionLog struct {
	mu     sync.Mutex
	events []audit.Event
}

func (r *actionLog) Emit(_ context.Context, e audit.Event) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.events = append(r.events, e)
	return nil
}

func (r *actionLog) actions() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []string
	for _, e := range r.events {
		out = append(out, string(e.Action))
	}
	return out
}

func serveWith(t *testing.T, env map[string]string, tune func(*Config), args ...string) (string, int, bool) {
	t.Helper()
	_, vars := startDaemonWith(t, "", storeEnvScript, tune)
	for k, v := range env {
		vars[k] = v
	}
	var out, errOut bytes.Buffer
	code, handled := Handle(context.Background(), lookupOf(vars), args, IO{Out: &out, ErrOut: &errOut})
	return out.String() + errOut.String(), code, handled
}

func TestServedVerbLearnsTheBackendNameFromTheDaemon(t *testing.T) {
	out, code, handled := serveWith(t, nil, func(c *Config) { c.ChildStore = namedExecSource{} }, "connection", "list")
	if !handled || code != 0 {
		t.Fatalf("handled=%v code=%d out=%q", handled, code, out)
	}
	for _, want := range []string{"fd:3", "name:file", "read:ok"} {
		if !strings.Contains(out, want) {
			t.Errorf("output %q missing %q", out, want)
		}
	}
}

// A source that names no backend leaves the variable out, so the child's store keeps the broker's name.
func TestServedVerbWithoutASourceNameKeepsTheBrokerDefault(t *testing.T) {
	out, _, _ := serveWith(t, nil, func(c *Config) { c.ChildStore = execSource{} }, "connection", "list")
	if !strings.Contains(out, "fd:3 name: ") {
		t.Fatalf("output %q: want the descriptor and no name", out)
	}
}

// A daemon without a child store, such as an older one, passes the verb neither the descriptor nor a name.
func TestServedVerbWithoutAChildStoreGetsNoDescriptor(t *testing.T) {
	out, code, handled := serveWith(t, nil, nil, "connection", "list")
	if !handled || code != 0 || !strings.Contains(out, "fd: name: ") || strings.Contains(out, "read:ok") {
		t.Fatalf("handled=%v code=%d out=%q", handled, code, out)
	}
}

func TestServedVerbsOfAnAgentKeepTheirMarkerWithTheChildStore(t *testing.T) {
	agent := map[string]string{"KEYLATCH_AGENT_SESSION": "1"}
	for _, args := range [][]string{{"connection", "list"}, {"connection", "show", "demo"}, {"run", "demo", "--action", "list"}} {
		out, code, handled := serveWith(t, agent, func(c *Config) { c.ChildStore = namedExecSource{} }, args...)
		if !handled || code != 0 || !strings.Contains(out, "agent:1") {
			t.Errorf("%v: handled=%v code=%d out=%q; want the verb to run as an agent session", args, handled, code, out)
		}
	}
}

// What an agent is told does not depend on the daemon having a child store.
func TestAgentRefusalsAreTheSameWithAndWithoutTheChildStore(t *testing.T) {
	agent := map[string]string{"KEYLATCH_AGENT_SESSION": "1"}
	for _, args := range [][]string{
		{"config", "backup"},                          // returns values: refused to an agent
		{"connection", "add", "demo"},                 // a write: stays local
		{"run", "demo", "--agent", "x", "--", "true"}, // starts a harness: stays local
		{"connection", "rollback", "demo"},            // a write: stays local
	} {
		without, codeW, handledW := serveWith(t, agent, nil, args...)
		with, codeS, handledS := serveWith(t, agent, func(c *Config) { c.ChildStore = namedExecSource{} }, args...)
		if without != with || codeW != codeS || handledW != handledS {
			t.Errorf("%v differs: without (%v,%d,%q) with (%v,%d,%q)", args, handledW, codeW, without, handledS, codeS, with)
		}
	}
	if out, code, handled := serveWith(t, agent, func(c *Config) { c.ChildStore = namedExecSource{} }, "config", "backup"); !handled || code != 2 || !strings.Contains(out, "not available to agent callers") {
		t.Fatalf("backup for an agent: handled=%v code=%d out=%q", handled, code, out)
	}
}

// Reading the store through the descriptor adds no audit event: each served verb is one decision and one exit.
func TestServedVerbAuditCountIsTheSameWithTheChildStore(t *testing.T) {
	var plain, shared actionLog
	if _, code, _ := serveWith(t, nil, func(c *Config) { c.Audit = &plain }, "connection", "list"); code != 0 {
		t.Fatal("verb failed without a child store")
	}
	for range 3 {
		if _, code, _ := serveWith(t, nil, func(c *Config) { c.Audit = &shared; c.ChildStore = namedExecSource{} }, "connection", "list"); code != 0 {
			t.Fatal("verb failed with the child store")
		}
	}
	for range 100 {
		if len(plain.actions()) >= 2 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	want := []string{string(audit.ActionRunDecided), string(audit.ActionRunExited)}
	if got := plain.actions(); strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("events without the store = %v, want %v", got, want)
	}
	// Three daemons, one verb each, all into one recorder: exactly three decisions and three exits.
	// An exit is recorded just after the closing frame is sent, so wait for the last one.
	for range 100 {
		if len(shared.actions()) >= 6 && len(plain.actions()) >= 2 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	got := shared.actions()
	if len(got) != 6 {
		t.Fatalf("events with the store = %v; want a decision and an exit per verb and nothing for the reads", got)
	}
	for _, a := range got {
		if a != want[0] && a != want[1] {
			t.Fatalf("unexpected event %q among %v", a, got)
		}
	}
}

func humansOnly(c *Config) { c.ChildStore = namedExecSource{}; c.ChildStoreHumansOnly = true }

// With the store limited to humans, the verbs of an agent, a host or a service get no descriptor and no
// store variable: they open the vault themselves, as without a daemon. A human's still get both.
func TestChildStoreIsOnlyForHumanCallers(t *testing.T) {
	out, code, handled := serveWith(t, nil, humansOnly, "connection", "list")
	if !handled || code != 0 || !strings.Contains(out, "fd:3 name:file") || !strings.Contains(out, "read:ok") {
		t.Fatalf("human: handled=%v code=%d out=%q", handled, code, out)
	}
	for name, signal := range map[string]string{"a marked session": "KEYLATCH_AGENT_SESSION", "a known harness": "CLAUDECODE"} {
		for _, args := range [][]string{{"connection", "list"}, {"connection", "show", "demo"}, {"run", "demo", "--action", "list"}} {
			out, code, handled := serveWith(t, map[string]string{signal: "1"}, humansOnly, args...)
			if !handled || code != 0 {
				t.Fatalf("%s %v: handled=%v code=%d out=%q", name, args, handled, code, out)
			}
			if !strings.Contains(out, "fd: name: ") || strings.Contains(out, "read:ok") || !strings.Contains(out, "agent:1") {
				t.Errorf("%s %v: the verb got a store or lost its marker: %q", name, args, out)
			}
		}
	}
}

// A caller that is not human gets no store even when the daemon classifies it from the peer alone.
func TestChildStoreIsNotGivenToHostOrServiceCallers(t *testing.T) {
	for _, kind := range []Kind{KindHost, KindAgent} {
		out, resp := runExec(t, Config{ChildStore: execSource{}, ChildStoreHumansOnly: true}, kind, "connection", "list")
		if strings.Contains(out, "fd:3") || strings.Contains(out, "reply:{") {
			t.Errorf("%s got the store: %q %+v", kind, out, resp)
		}
	}
	out, _ := runExec(t, Config{ChildStore: execSource{}, ChildStoreHumansOnly: true}, KindHuman, "connection", "list")
	if !strings.Contains(out, "fd:3") {
		t.Errorf("human got no store: %q", out)
	}
	// The broker sets no such limit: every kind keeps the store it has today.
	out, _ = runExec(t, Config{ChildStore: execSource{}}, KindAgent, "connection", "list")
	if !strings.Contains(out, "fd:3") {
		t.Errorf("without the limit an agent's verb lost its store: %q", out)
	}
}
