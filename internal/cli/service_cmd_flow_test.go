//go:build unix

package cli

import (
	"strings"
	"testing"

	"github.com/keylatch/keylatch/internal/brokerapi"
)

func TestMacAddCreatesAccountThenEnrolls(t *testing.T) {
	f, m := macFixture(t)
	if err := f.run(t, enrollWorker...); err != nil {
		t.Fatalf("add: %v\n%s", err, f.out)
	}
	if !m.has("write plist") || !m.has("broker enroll worker.service") {
		t.Fatalf("events = %v", m.events)
	}
	if m.index("write plist") > m.index("broker enroll") {
		t.Fatalf("the broker was asked before the LaunchDaemon existed: %v", m.events)
	}
	if !strings.Contains(m.plist(t, "worker"), "/usr/local/libexec/worker") {
		t.Fatalf("plist does not run the program:\n%s", m.plist(t, "worker"))
	}
	out := f.out.String()
	for _, want := range []string{"enrolled worker.service for app-db", "pin: pinned to the code requirement", "keylatch run app-db --runtime service"} {
		if !strings.Contains(out, want) {
			t.Errorf("output missing %q:\n%s", want, out)
		}
	}
}

func TestMacAddUndoesWhatItCreatedWhenTheBrokerRefuses(t *testing.T) {
	f, m := macFixture(t)
	f.broker.answer = func(req brokerapi.Request) brokerapi.Response {
		return brokerapi.Response{OK: false, Error: "denied"}
	}
	err := f.run(t, enrollWorker...)
	if err == nil {
		t.Fatalf("a refused enrollment succeeded\n%s", f.out)
	}
	if !m.has("rm plist") {
		t.Fatalf("the LaunchDaemon was left behind: %v", m.events)
	}
	if m.has("launchctl bootstrap") {
		t.Fatalf("a refused service was loaded: %v", m.events)
	}
}

func TestMacRemoveDeletesTheServiceAfterTheBrokerRevokes(t *testing.T) {
	f, m := macFixture(t)
	if err := f.run(t, enrollWorker...); err != nil {
		t.Fatal(err)
	}
	m.enrolled = []string{"app-db worker.service"}
	m.events = nil
	f.out.Reset()
	if err := f.run(t, "remove", "app-db"); err != nil {
		t.Fatalf("remove: %v\n%s", err, f.out)
	}
	if m.index("broker revoke") < 0 || m.index("rm plist") < m.index("broker revoke") {
		t.Fatalf("the service was removed before the broker revoked: %v", m.events)
	}
	if !strings.Contains(f.out.String(), "removed its LaunchDaemon") {
		t.Fatalf("output:\n%s", f.out)
	}
}

func TestMacRemoveKeepsAServiceEnrolledForAnotherConnection(t *testing.T) {
	f, m := macFixture(t)
	m.enrolled = []string{"app-db worker.service", "other worker.service"}
	if err := f.run(t, "remove", "app-db", "--unit", "worker.service"); err != nil {
		t.Fatalf("remove: %v\n%s", err, f.out)
	}
	if m.has("rm plist") {
		t.Fatalf("the shared service was removed: %v", m.events)
	}
	if !strings.Contains(f.out.String(), "enrolled for another connection") {
		t.Fatalf("output:\n%s", f.out)
	}
}
