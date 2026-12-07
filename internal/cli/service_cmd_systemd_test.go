package cli

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keylatch/keylatch/internal/brokerapi"
	"github.com/keylatch/keylatch/internal/exitcode"
)

// systemdFixture runs the service commands as they run where units are sealed
// into credential files: no platform hooks.
func systemdFixture(t *testing.T) *serviceFixture {
	t.Helper()
	f := newServiceFixture(t)
	prevPrep, prevEnroll, prevRevoke := platformPrepare, platformEnroll, platformRevoke
	platformPrepare, platformEnroll, platformRevoke = nil, nil, nil
	t.Cleanup(func() { platformPrepare, platformEnroll, platformRevoke = prevPrep, prevEnroll, prevRevoke })
	f.broker.answer = func(req brokerapi.Request) brokerapi.Response {
		switch req.Op {
		case brokerapi.OpServiceEnroll:
			return brokerapi.Response{OK: true, Service: &brokerapi.ServiceResult{Capability: []byte("0123456789abcdef0123456789abcdef")}}
		case brokerapi.OpServiceList:
			return brokerapi.Response{OK: true, Service: &brokerapi.ServiceResult{Services: []brokerapi.ServiceInfo{
				{Connection: "app-db", Unit: "a.service", Scope: "system"},
				{Connection: "mail", Unit: "m.service", Scope: "user", Changed: true, Detail: "ExecStart differs"},
			}}}
		}
		return brokerapi.Response{OK: true}
	}
	return f
}

func TestServiceAddSealsTheCapabilityAndPrintsUnitLines(t *testing.T) {
	f := systemdFixture(t)
	require.NoError(t, f.run(t, "add", "app-db", "--unit", "a.service", "--unit", "b.service"), f.out.String())

	require.Len(t, f.sealed, 1)
	assert.Equal(t, "system", f.sealed[0].scope)
	assert.Equal(t, "app-db", f.sealed[0].connection)
	assert.Equal(t, "/etc/credstore.encrypted/keylatch-app-db.cred", f.sealed[0].dest)
	assert.Equal(t, "0123456789abcdef0123456789abcdef", string(f.sealed[0].capability))

	var enroll *brokerapi.ServiceRequest
	for _, r := range f.broker.requests {
		if r.Op == brokerapi.OpServiceEnroll {
			enroll = r.Service
		}
	}
	require.NotNil(t, enroll)
	assert.Equal(t, []string{"a.service", "b.service"}, enroll.Units)
	assert.Equal(t, "system", enroll.Scope)
	assert.False(t, enroll.AllowTransient)

	out := f.out.String()
	assert.Contains(t, out, "enrolled a.service, b.service for app-db (system scope)")
	assert.Contains(t, out, "LoadCredentialEncrypted=")
	assert.Contains(t, out, "Environment=KEYLATCH_SERVICE_CONNECTION=app-db")
	assert.Contains(t, out, "[Service]")
}

func TestServiceAddUserScopeSealsIntoTheUsersCredstore(t *testing.T) {
	f := systemdFixture(t)
	require.NoError(t, f.run(t, "add", "app-db", "--unit", "a.service", "--scope", "user", "--allow-transient", "--format", "json"), f.out.String())
	require.Len(t, f.sealed, 1)
	assert.Equal(t, "user", f.sealed[0].scope)
	assert.Contains(t, strings.ReplaceAll(f.sealed[0].dest, `\`, "/"), ".config/credstore.encrypted/keylatch-app-db.cred")
	for _, r := range f.broker.requests {
		if r.Op == brokerapi.OpServiceEnroll {
			assert.True(t, r.Service.AllowTransient)
			assert.Equal(t, "user", r.Service.Scope)
		}
	}
	assert.Contains(t, f.out.String(), `"lines"`)
}

func TestServiceAddRefusesBadInputBeforeAskingTheBroker(t *testing.T) {
	for name, c := range map[string]struct {
		args []string
		want string
	}{
		"no unit":            {[]string{"add", "app-db"}, "at least one --unit is required"},
		"bad scope":          {[]string{"add", "app-db", "--unit", "a.service", "--scope", "global"}, "--scope must be system or user"},
		"bad name":           {[]string{"add", "-bad", "--unit", "a.service"}, "unknown shorthand flag"},
		"name with a slash":  {[]string{"add", "a/b", "--unit", "a.service"}, "is not a connection name a unit credential can carry"},
		"program on systemd": {[]string{"add", "app-db", "--unit", "a.service", "--", "/bin/true"}, "a program after -- names the program of a macOS service"},
	} {
		f := systemdFixture(t)
		err := f.run(t, c.args...)
		require.Error(t, err, name)
		assert.Contains(t, err.Error(), c.want, name)
		assert.Empty(t, f.broker.requests, name)
		assert.Empty(t, f.sealed, name)
	}
}

func TestServiceAddRefusedByTheBrokerSealsNothing(t *testing.T) {
	f := systemdFixture(t)
	f.broker.refuse = true
	err := f.run(t, "add", "app-db", "--unit", "a.service")
	require.Error(t, err)
	assert.Empty(t, f.sealed)
}

func TestServiceAddReportsASealFailure(t *testing.T) {
	f := systemdFixture(t)
	prev := sealCredential
	sealCredential = func(_ context.Context, _, _, _ string, _ []byte) error { return errors.New("no systemd-creds") }
	t.Cleanup(func() { sealCredential = prev })
	err := f.run(t, "add", "app-db", "--unit", "a.service")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "seal the credential: no systemd-creds")
	assert.Equal(t, exitcode.OperationFailed, caExitCode(err), err)
}

func TestServiceCommandsNeedAHumanInAnAgentSession(t *testing.T) {
	for _, args := range [][]string{{"add", "app-db", "--unit", "a.service"}, {"remove", "app-db"}} {
		f := systemdFixture(t)
		caSetLLMSession(t)
		err := f.run(t, args...)
		require.Error(t, err, args)
		assert.Contains(t, err.Error(), "needs a human", args)
		assert.Empty(t, f.broker.requests, args)
	}
}

func TestServiceRemoveSaysWhatItRevoked(t *testing.T) {
	f := systemdFixture(t)
	require.NoError(t, f.run(t, "remove", "app-db"), f.out.String())
	assert.Contains(t, f.out.String(), "revoked every unit of app-db")

	f.out.Reset()
	require.NoError(t, f.run(t, "remove", "app-db", "--unit", "a.service"), f.out.String())
	assert.Contains(t, f.out.String(), "revoked a.service for app-db")
	last := f.broker.requests[len(f.broker.requests)-1]
	assert.Equal(t, brokerapi.OpServiceRevoke, last.Op)
	assert.Equal(t, "a.service", last.Service.Unit)
}

func TestServiceRemoveFailsWhenTheBrokerRefuses(t *testing.T) {
	f := systemdFixture(t)
	f.broker.refuse = true
	require.Error(t, f.run(t, "remove", "app-db"))
}

func TestServiceListTextAndJSON(t *testing.T) {
	f := systemdFixture(t)
	require.NoError(t, f.run(t, "list"), f.out.String())
	out := f.out.String()
	assert.Regexp(t, `app-db\s+a\.service\s+system\s+ok`, out)
	assert.Regexp(t, `mail\s+m\.service\s+user\s+CHANGED: ExecStart differs`, out)

	f.out.Reset()
	require.NoError(t, f.run(t, "list", "--json"), f.out.String())
	var got struct {
		Services []brokerapi.ServiceInfo `json:"services"`
	}
	require.NoError(t, json.Unmarshal(f.out.Bytes(), &got))
	require.Len(t, got.Services, 2)
	assert.True(t, got.Services[1].Changed)
}

func TestServiceListEmptyIsAnEmptyArray(t *testing.T) {
	f := systemdFixture(t)
	f.broker.answer = func(brokerapi.Request) brokerapi.Response {
		return brokerapi.Response{OK: true, Service: &brokerapi.ServiceResult{}}
	}
	require.NoError(t, f.run(t, "list", "--json"))
	assert.Contains(t, f.out.String(), `"services": []`)
}

func TestServiceListFailsWhenTheBrokerAnswersWithAnError(t *testing.T) {
	f := systemdFixture(t)
	f.broker.answer = func(brokerapi.Request) brokerapi.Response {
		return brokerapi.Response{OK: false, Error: "broken"}
	}
	err := f.run(t, "list")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "service list")
}

func TestServiceAddUsesTheScopeOfAnExistingEnrollmentForTheUnitLines(t *testing.T) {
	f := systemdFixture(t)
	f.broker.answer = func(req brokerapi.Request) brokerapi.Response {
		switch req.Op {
		case brokerapi.OpServiceEnroll:
			return brokerapi.Response{OK: true, Service: &brokerapi.ServiceResult{Capability: []byte("0123456789abcdef0123456789abcdef")}}
		case brokerapi.OpServiceList:
			return brokerapi.Response{OK: true, Service: &brokerapi.ServiceResult{Services: []brokerapi.ServiceInfo{{Connection: "app-db", Unit: "a.service", Scope: "user"}}}}
		}
		return brokerapi.Response{OK: true}
	}
	require.NoError(t, f.run(t, "add", "app-db", "--unit", "a.service"), f.out.String())
	assert.Contains(t, f.out.String(), ".config/credstore.encrypted/keylatch-app-db.cred", "the unit lines follow the enrollment the broker lists")
}

func TestCredentialPathNamesTheSystemdStore(t *testing.T) {
	p, err := credentialPath("system", "app-db")
	require.NoError(t, err)
	assert.Equal(t, "/etc/credstore.encrypted/keylatch-app-db.cred", p)
	assert.Equal(t, []string{
		"LoadCredentialEncrypted=keylatch-app-db:/x/y.cred",
		"Environment=KEYLATCH_SERVICE_CONNECTION=app-db",
	}, unitLines("app-db", "/x/y.cred"))
}
