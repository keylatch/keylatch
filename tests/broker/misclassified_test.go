//go:build broker

package broker_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/keylatch/keylatch/tests/broker/brokertest"
)

const (
	testPolkitRule = "/etc/polkit-1/rules.d/49-keylatch-test.rules"
	testPolkitOff  = testPolkitRule + ".off"
)

// polkitAnswersYes reports whether polkit would approve dev.keylatch.privileged
// for the test user without asking, by running pkcheck as that user for its own
// shell. It is how the tests wait for polkitd to notice a rule change.
func polkitAnswersYes(t *testing.T, b *brokertest.Broker) bool {
	t.Helper()
	res := b.AsUser(t, "sh", "-c", `pkcheck --action-id dev.keylatch.privileged --process "$$"`)
	return res.Code == 0
}

func waitPolkit(t *testing.T, b *brokertest.Broker, want bool) {
	t.Helper()
	for deadline := time.Now().Add(15 * time.Second); time.Now().Before(deadline); time.Sleep(250 * time.Millisecond) {
		if polkitAnswersYes(t, b) == want {
			return
		}
	}
	t.Fatalf("polkit did not settle on answering YES = %v", want)
}

// withoutPresence makes sure no test presence rule answers YES while fn runs.
// brokertest's RequirePresence leaves a polkit rule in place for the rest of
// the package run, so an earlier test file may have installed it; without this
// a "needs presence" assertion would pass vacuously. The rule is renamed aside
// and renamed back (keeping its owner and mode) from t.Cleanup.
//
// If the test binary is killed between the two renames, the rule stays renamed
// until it is moved back by hand.
func withoutPresence(t *testing.T, b *brokertest.Broker, fn func()) {
	t.Helper()
	if runtime.GOOS != "linux" {
		fn() // no test presence key exists on macOS and Windows; presence needs a platform key
		return
	}
	if brokertest.HasPolkit() && b.Privileged(t, "test", "-e", testPolkitRule).Code == 0 {
		if res := b.Privileged(t, "mv", testPolkitRule, testPolkitOff); res.Code != 0 {
			t.Fatalf("move the test polkit rule aside: %s", res.Output())
		}
		t.Cleanup(func() {
			if res := b.Privileged(t, "mv", testPolkitOff, testPolkitRule); res.Code != 0 {
				t.Errorf("put the test polkit rule back: %s", res.Output())
			}
			waitPolkit(t, b, true)
		})
		waitPolkit(t, b, false)
	}
	fn()
}

type daemonState struct {
	Daemon struct {
		Reachable bool   `json:"reachable"`
		Error     string `json:"error"`
		KeyID     string `json:"key_id"`
		Policy    string `json:"policy"`
		Secrets   int    `json:"secrets"`
	} `json:"daemon"`
}

func stateOf(t *testing.T, b *brokertest.Broker) daemonState {
	t.Helper()
	res := b.AsUser(t, b.Keylatch, "broker", "status", "--json")
	var st daemonState
	if err := json.Unmarshal([]byte(res.Stdout), &st); err != nil || !st.Daemon.Reachable {
		t.Fatalf("broker status: exit %d, %v:\n%s", res.Code, err, res.Output())
	}
	return st
}

// A caller the broker classifies host (an ordinary process of the user, which
// is also what an agent that escaped its scope looks like) gets no human-only
// action when nobody answers the presence prompt. The in-process
// table test covers every operation; this proves the installed daemon, its peer
// identification and its real presence method agree. The refusal must come from
// the presence check, not from some other failure.
func TestMisclassifiedHostGainsNothingWithoutPresence(t *testing.T) {
	b := brokertest.Setup(t)
	// Every refused prompt below counts toward the presence lockout of this
	// user, so the broker starts over for the tests that follow.
	t.Cleanup(func() { b.RestartBroker(t) })
	out := filepath.Join(b.UserDir(t), "machine.pem")
	withoutPresence(t, b, func() {
		before := stateOf(t, b)
		for _, tc := range []struct {
			name string
			args []string
		}{
			{"key rotation", []string{"config", "keys", "rotate"}},
			{"adopt (setup scope)", []string{"broker", "adopt"}},
			{"export", []string{"broker", "uninstall", "--export"}},
			{"service enrolment", append([]string{"broker", "service", "add", "app", "--unit", testUnit()}, serviceProgram()...)},
			{"machine credential", []string{"broker", "machine", "add", "--domain", "app", "--name", "m", "--caps", "call", "--ttl", "1h", "--out", out}},
		} {
			t.Run(tc.name, func(t *testing.T) {
				if tc.name == "service enrolment" && runtime.GOOS == "darwin" {
					t.Skip("on macOS enrolment creates the service's account with sudo before the broker is asked; TestMacServiceCredentials covers its presence gate")
				}
				res := b.AsUser(t, b.Keylatch, tc.args...)
				text := strings.ToLower(res.Output())
				if res.Code == 0 {
					t.Fatalf("%v succeeded without presence:\n%s", tc.args, res.Output())
				}
				// The refusal says why: polkit refused (Linux), or presence is unavailable
				// or required (macOS and Windows have no presence key in this suite).
				if !strings.Contains(text, "polkit") && !strings.Contains(text, "presence") {
					t.Fatalf("%v failed, but not for want of presence:\n%s", tc.args, res.Output())
				}
			})
		}
		if written(t, b, out) {
			t.Error("a machine credential was written")
		}
		if after := stateOf(t, b); after != before {
			t.Fatalf("the broker changed: %+v to %+v", before.Daemon, after.Daemon)
		}
	})
}

// With the test presence rule in place, the same host does the action: the
// prompt, not the classification, is the gate. A machine credential is issued
// and revoked again so the shared install is left as it was.
func TestMisclassifiedHostWithPresenceIsServed(t *testing.T) {
	b := brokertest.Setup(t)
	b.RequirePresence(t)
	if runtime.GOOS == "linux" {
		waitPolkit(t, b, true)
	}
	out := filepath.Join(b.UserDir(t), "machine.pem")
	res := b.AsUser(t, b.Keylatch, "broker", "machine", "add", "--domain", "app", "--name", "mpos", "--caps", "call", "--ttl", "1h", "--out", out)
	if res.Code != 0 {
		t.Fatalf("machine issue with presence:\n%s", res.Output())
	}
	t.Cleanup(func() { b.AsUser(t, b.Keylatch, "broker", "machine", "remove", "mpos") })
	if !written(t, b, out) {
		t.Fatalf("no credential was written at %s", out)
	}
}

// serviceProgram is what an enrolment names after --: macOS pins the program a
// service runs, by its absolute path; the other platforms take none.
func serviceProgram() []string {
	if runtime.GOOS == "darwin" {
		return []string{"--", "/usr/bin/true"}
	}
	return nil
}

// written reports whether the file a command run as the test user wrote
// exists. The user's directory is closed to the runner, so it is checked
// with privilege where the user is another account.
func written(t *testing.T, b *brokertest.Broker, path string) bool {
	t.Helper()
	if runtime.GOOS == "windows" {
		_, err := os.Stat(path)
		return err == nil
	}
	return b.Privileged(t, "test", "-e", path).Code == 0
}

// testUnit is a service name the platform accepts for an enrolment that the
// test expects to be refused for want of presence, not for its name: macOS
// takes lowercase letters, digits and underscores only.
func testUnit() string {
	if runtime.GOOS == "darwin" {
		return "keylatch_test.service"
	}
	return "keylatch-test.service"
}
