//go:build unix

package cli

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keylatch/keylatch/internal/brokerapi"
	"github.com/keylatch/keylatch/internal/exitcode"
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

func TestMacAddAgainReplacesTheServiceTheBrokerListsAsYours(t *testing.T) {
	f, m := macFixture(t)
	require.NoError(t, f.run(t, enrollWorker...), f.out.String())
	m.enrolled = []string{"app-db worker.service"}
	m.events = nil
	again := []string{"add", "app-db", "--unit", "worker.service", "--", "/usr/local/libexec/worker2", "--serve"}
	require.NoError(t, f.run(t, again...), f.out.String())
	assert.Contains(t, m.plist(t, "worker"), "/usr/local/libexec/worker2", "the LaunchDaemon runs the new program")
	assert.True(t, m.has("broker enroll worker.service"))
}

func TestMacAddRefusesAnAccountThatIsNotAnEnrollment(t *testing.T) {
	f, m := macFixture(t)
	require.NoError(t, f.run(t, enrollWorker...), f.out.String())
	m.events = nil
	err := f.run(t, enrollWorker...)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "exists and is not one of yours")
	assert.Contains(t, err.Error(), "sudo dscl . -delete /Users/_kl_svc_worker")
	assert.Empty(t, m.events, "nothing is touched")
}

func TestMacAddStopsWhenTheProgramCannotBePinned(t *testing.T) {
	f, m := macFixture(t)
	macPinOf = func(context.Context, []string) (string, error) { return "", errors.New("unsigned") }
	err := f.run(t, enrollWorker...)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "read the code requirement of /usr/local/libexec/worker: unsigned")
	assert.Equal(t, exitcode.OperationFailed, caExitCode(err))
	assert.Empty(t, m.events)
}

func TestMacAddReportsAFailureToCreateTheAccount(t *testing.T) {
	f, m := macFixture(t)
	m.failOn = "-create"
	err := f.run(t, enrollWorker...)
	require.Error(t, err)
	assert.Equal(t, exitcode.OperationFailed, caExitCode(err))
	assert.False(t, m.has("broker enroll"), "the broker is not asked about a service that was not created")
}

func TestMacAddRefusesAProgramTheBrokerWouldNotEnroll(t *testing.T) {
	f, m := macFixture(t)
	prev := macCheckProgram
	macCheckProgram = func([]string) error { return errors.New("the program is writable by others") }
	t.Cleanup(func() { macCheckProgram = prev })
	err := f.run(t, enrollWorker...)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "the program is writable by others")
	assert.Equal(t, exitcode.UserError, caExitCode(err))
	assert.Empty(t, m.events)
}

func TestMacRemoveReportsAServiceThatCouldNotBeDeleted(t *testing.T) {
	f, m := macFixture(t)
	m.enrolled = []string{"app-db worker.service"}
	m.failOn = "rm"
	err := f.run(t, "remove", "app-db")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "worker.service")
	assert.True(t, m.has("broker revoke"), "the broker revoked before the cleanup failed")
}
