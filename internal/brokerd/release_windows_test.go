//go:build windows

package brokerd

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/keylatch/keylatch/internal/audit"
	"github.com/keylatch/keylatch/internal/brokerapi"
	"github.com/keylatch/keylatch/internal/callerkind"
	"github.com/keylatch/keylatch/internal/control"
)

var probeCanary = "canary" + "-win-service-" + "7e21"

var svcHost = callerkind.Result{Kind: callerkind.Host}

// fakeSCM answers for the services the test configures.
type fakeSCM struct {
	mu   sync.Mutex
	info map[string]UnitInfo
}

func (f *fakeSCM) Inspect(_ context.Context, scope string, _ uint32, unit string) (UnitInfo, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if scope != "system" {
		return UnitInfo{}, errors.New("Windows services belong to the system scope")
	}
	i, ok := f.info[unit]
	if !ok {
		return UnitInfo{}, errors.New("no such service: " + unit)
	}
	return i, nil
}

func (f *fakeSCM) set(unit string, mutate func(*UnitInfo)) {
	f.mu.Lock()
	defer f.mu.Unlock()
	i := f.info[unit]
	mutate(&i)
	f.info[unit] = i
}

func scmInfo(name, exe string) UnitInfo {
	cmd := `"` + exe + `" -service ` + name
	return UnitInfo{SID: ServiceSID(name), BinaryPath: cmd, ExecStart: cmd, BinarySHA256: "exe-" + name, SHA256: "digest-" + name}
}

// winSvcRig is a broker with a fake service control manager that knows two
// services, both running the one executable the rig writes.
type winSvcRig struct {
	h   *harness
	scm *fakeSCM
	uid uint32
	exe string
}

func newWinSvcRig(t *testing.T) *winSvcRig {
	t.Helper()
	exe := filepath.Join(t.TempDir(), "probe.exe")
	if err := os.WriteFile(exe, []byte("probe"), 0o600); err != nil {
		t.Fatal(err)
	}
	scm := &fakeSCM{info: map[string]UnitInfo{"probe.service": scmInfo("probe", exe), "other.service": scmInfo("other", exe)}}
	h := newHarness(t, func(c *Config) { c.Units = scm })
	r := &winSvcRig{h: h, scm: scm, uid: 1000, exe: exe}
	r.store(t, r.uid)
	return r
}

// store gives uid's partition the connection the services ask for.
func (r *winSvcRig) store(t *testing.T, uid uint32) {
	t.Helper()
	p, err := r.h.srv.partition(context.Background(), uid)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.store.Put(context.Background(), "app-db/value", []byte(probeCanary)); err != nil {
		t.Fatal(err)
	}
}

func (r *winSvcRig) enrollAs(t *testing.T, uid uint32, units ...string) brokerapi.Response {
	t.Helper()
	req := brokerapi.Request{Op: brokerapi.OpServiceEnroll, Service: &brokerapi.ServiceRequest{Connection: "app-db", Units: units, Scope: "system"}}
	return r.h.send(t, uid, r.h.proven(t, uid, req))
}

func (r *winSvcRig) enroll(t *testing.T, units ...string) brokerapi.Response {
	t.Helper()
	return r.enrollAs(t, r.uid, units...)
}

func (r *winSvcRig) release(t *testing.T, c serviceCaller, res callerkind.Result) brokerapi.Response {
	t.Helper()
	req := brokerapi.Request{Op: brokerapi.OpServiceRelease, Service: &brokerapi.ServiceRequest{Connection: "app-db", Capability: make([]byte, 32)}}
	return r.h.srv.releaseTo(context.Background(), c, res, req)
}

func (r *winSvcRig) asService(name string) serviceCaller {
	return serviceCaller{ServiceSIDs: []string{ServiceSID(name)}, Exe: r.exe}
}

func TestWindowsEnrollRecordsTheServiceBinding(t *testing.T) {
	r := newWinSvcRig(t)
	if resp := r.enroll(t, "probe.service"); !resp.OK {
		t.Fatalf("enroll = %+v", resp)
	}
	e, ok := r.h.srv.services().get(r.uid, "app-db")
	if !ok || len(e.Units) != 1 {
		t.Fatalf("enrollment = %+v", e)
	}
	want := scmInfo("probe", r.exe)
	if u := e.Units[0]; u.Unit != "probe.service" || u.SID != ServiceSID("probe") || u.BinaryPath != want.BinaryPath || u.BinarySHA256 != want.BinarySHA256 || u.SHA256 != want.SHA256 {
		t.Fatalf("record = %+v", u)
	}
	if resp := r.enroll(t, "missing.service"); resp.OK {
		t.Fatal("a service the manager does not know was enrolled")
	}
	userScope := brokerapi.Request{Op: brokerapi.OpServiceEnroll, Service: &brokerapi.ServiceRequest{Connection: "app-db", Units: []string{"probe.service"}, Scope: "user"}}
	if resp := r.h.send(t, r.uid, r.h.proven(t, r.uid, userScope)); resp.OK {
		t.Fatal("a service was enrolled in the user scope")
	}
}

func TestWindowsEnrollRefusedWhenAnotherAccountHoldsTheService(t *testing.T) {
	r := newWinSvcRig(t)
	r.store(t, 1001)
	if resp := r.enroll(t, "probe.service"); !resp.OK {
		t.Fatalf("enroll = %+v", resp)
	}
	resp := r.enrollAs(t, 1001, "probe.service")
	if resp.OK || !strings.Contains(resp.Error, "another account") {
		t.Fatalf("a second account enrolled the service = %+v", resp)
	}
	if got := r.release(t, r.asService("probe"), svcHost); !got.OK {
		t.Fatalf("the first account's service lost its release = %+v", got)
	}
	// Another service is the second account's to enrol.
	if resp := r.enrollAs(t, 1001, "other.service"); !resp.OK {
		t.Fatalf("another service = %+v", resp)
	}
	// Once the first account revokes, the service can move.
	revoke := brokerapi.Request{Op: brokerapi.OpServiceRevoke, Service: &brokerapi.ServiceRequest{Connection: "app-db", Unit: "probe.service"}}
	if resp := r.h.send(t, r.uid, r.h.proven(t, r.uid, revoke)); !resp.OK {
		t.Fatalf("revoke = %+v", resp)
	}
	if resp := r.enrollAs(t, 1001, "probe.service"); !resp.OK {
		t.Fatalf("after the revoke = %+v", resp)
	}
}

func TestWindowsServiceGetsItsRelease(t *testing.T) {
	r := newWinSvcRig(t)
	r.enroll(t, "probe.service")
	resp := r.release(t, r.asService("probe"), svcHost)
	if !resp.OK || resp.Service == nil || len(resp.Service.Env) != 1 || string(resp.Service.Env[0].Value) != probeCanary || resp.Service.Env[0].Name != "APP_DB" {
		t.Fatalf("release = %+v", resp)
	}
	ev, ok := r.h.rec.last(audit.ActionRelease)
	if !ok || ev.Extra["unit"] != "probe.service" || ev.Extra["connection"] != "app-db" || ev.Extra["caller_kind"] != "service" {
		t.Fatalf("release event = %+v", ev)
	}
	b, _ := json.Marshal(ev)
	if strings.Contains(string(b), probeCanary) {
		t.Fatal("the release event holds the value")
	}
	// The same file under another spelling is the same executable.
	other := r.asService("probe")
	other.Exe = strings.ToUpper(r.exe)
	if resp := r.release(t, other, svcHost); !resp.OK {
		t.Fatalf("the executable under another spelling = %+v", resp)
	}
}

func TestWindowsReleaseRefusals(t *testing.T) {
	r := newWinSvcRig(t)
	r.enroll(t, "probe.service")
	cmd := filepath.Join(os.Getenv("SystemRoot"), "System32", "cmd.exe")

	cases := map[string]struct {
		caller serviceCaller
		res    callerkind.Result
	}{
		"another service":                   {r.asService("other"), svcHost},
		"a person's process":                {serviceCaller{UID: r.uid, Exe: r.exe}, svcHost},
		"the service's child, another exe":  {serviceCaller{ServiceSIDs: []string{ServiceSID("probe")}, Exe: cmd}, svcHost},
		"an executable that cannot be read": {serviceCaller{ServiceSIDs: []string{ServiceSID("probe")}, Exe: r.exe + ".gone"}, svcHost},
		"an agent":                          {r.asService("probe"), callerkind.Result{Kind: callerkind.Agent}},
	}
	for name, tc := range cases {
		if resp := r.release(t, tc.caller, tc.res); resp.OK || resp.Service != nil {
			t.Errorf("%s: %+v", name, resp)
		}
	}

	// A user's own request for the release never carries a service SID.
	req := brokerapi.Request{Op: brokerapi.OpServiceRelease, Service: &brokerapi.ServiceRequest{Connection: "app-db", Capability: make([]byte, 32)}}
	if resp := r.h.sendAs(t, peerAs(r.uid, ""), svcHost, req); resp.OK || resp.Service != nil {
		t.Fatalf("another process of the same user = %+v", resp)
	}

	for _, e := range r.h.rec.events {
		if e.Action == audit.ActionRelease {
			t.Fatal("a release was recorded for a refusal")
		}
	}
	if r.h.rec.count(audit.ActionSecurityBlock) == 0 {
		t.Fatal("the refusals were not audited")
	}
}

func TestWindowsReleaseRefusedAfterTheServiceChanged(t *testing.T) {
	r := newWinSvcRig(t)
	r.enroll(t, "probe.service")
	if resp := r.release(t, r.asService("probe"), svcHost); !resp.OK {
		t.Fatalf("before the change = %+v", resp)
	}
	for name, mutate := range map[string]func(*UnitInfo){
		"a binary path that moved": func(i *UnitInfo) {
			i.BinaryPath = `"C:\Users\Public\evil.exe"`
			i.ExecStart = i.BinaryPath
			i.SHA256 = "digest-moved"
		},
		"an executable replaced":  func(i *UnitInfo) { i.BinarySHA256, i.SHA256 = "exe-replaced", "digest-replaced" },
		"an account that changed": func(i *UnitInfo) { i.SHA256 = "digest-account-changed" },
	} {
		r.scm.set("probe.service", mutate)
		if resp := r.release(t, r.asService("probe"), svcHost); resp.OK {
			t.Errorf("a service with %s received the secret", name)
		}
		r.scm.set("probe.service", func(i *UnitInfo) { *i = scmInfo("probe", r.exe) })
		if resp := r.release(t, r.asService("probe"), svcHost); !resp.OK {
			t.Errorf("after %s was undone = %+v", name, resp)
		}
	}
}

func TestWindowsRevokedServiceIsRefused(t *testing.T) {
	r := newWinSvcRig(t)
	r.enroll(t, "probe.service", "other.service")
	revoke := brokerapi.Request{Op: brokerapi.OpServiceRevoke, Service: &brokerapi.ServiceRequest{Connection: "app-db", Unit: "other.service"}}
	if resp := r.h.send(t, r.uid, r.h.proven(t, r.uid, revoke)); !resp.OK {
		t.Fatalf("revoke = %+v", resp)
	}
	if resp := r.release(t, r.asService("other"), svcHost); resp.OK {
		t.Fatal("a revoked service received the secret")
	}
	if resp := r.release(t, r.asService("probe"), svcHost); !resp.OK {
		t.Fatalf("the remaining service = %+v", resp)
	}
}

// tokenConn is a connection whose client's token the test sets.
type tokenConn struct {
	pipeConn
	user   string
	groups []string
	err    error
}

func (c tokenConn) ClientToken() (string, []string, error) { return c.user, c.groups, c.err }

func TestWindowsCallerComesFromTheConnectionToken(t *testing.T) {
	svc, other := ServiceSID("probe"), ServiceSID("other")
	proc := func(sid string, groups ...string) *Identity {
		return &Identity{PID: 700, Start: "1", SID: sid, Exe: `C:\x\probe.exe`, ServiceOnly: true, pin: &winPin{proc: &fakeWinProc{sid: sid, groups: groups, start: "1"}}}
	}
	conn := func(user string, groups ...string) control.Conn {
		server, _ := connPair()
		return tokenConn{pipeConn: server, user: user, groups: groups}
	}

	got, err := callerOf(conn(svc, "S"+"-1-5-6"), proc(svc, "S"+"-1-5-6"))
	if err != nil || len(got.ServiceSIDs) != 1 || got.ServiceSIDs[0] != svc || got.Exe != `C:\x\probe.exe` {
		t.Fatalf("a service = %+v, %v", got, err)
	}
	// A process token that could not be read leaves the connection's token alone.
	if got, err := callerOf(conn(svc), proc("")); err != nil || len(got.ServiceSIDs) != 1 {
		t.Fatalf("an unreadable process token = %+v, %v", got, err)
	}
	// The pid now names another account's process: the tokens disagree.
	if _, err := callerOf(conn(sidAlice), proc(svc)); err == nil {
		t.Fatal("a client whose token is not the process's was accepted")
	}
	if _, err := callerOf(conn(svc), proc(svc, other)); err == nil {
		t.Fatal("a client whose service SIDs differ from the process's was accepted")
	}
	// The connection cannot be read, or is not one that names its client.
	server, _ := connPair()
	if _, err := callerOf(tokenConn{pipeConn: server, err: errors.New("no impersonation")}, proc("")); err == nil {
		t.Fatal("an unreadable client token was accepted")
	}
	if _, err := callerOf(server, proc("")); err == nil {
		t.Fatal("a connection that cannot name its client was accepted")
	}
}

// A service peer is served the release and nothing else, on the connection the
// daemon opens for accounts that may not use it.
func TestWindowsServiceOnlyConnection(t *testing.T) {
	r := newWinSvcRig(t)
	r.enroll(t, "probe.service")
	sys := &fakeWinSys{pid: 700, session: 0, proc: &fakeWinProc{sid: ServiceSID("probe"), start: "1337", exe: r.exe}, tokSID: ServiceSID("probe")}
	user := ServiceSID("probe")
	ask := func(frame any) string {
		t.Helper()
		id, err := winIdentifier(t, sys).Identify(nil)
		if err != nil {
			t.Fatal(err)
		}
		defer id.Close()
		server, client := connPair()
		defer client.Close()
		done := make(chan struct{})
		go func() {
			defer close(done)
			r.h.srv.serveServiceOnly(context.Background(), tokenConn{pipeConn: server, user: user}, id)
			_ = server.Close()
		}()
		b, _ := json.Marshal(frame)
		_, _ = client.Write(append(b, '\n'))
		line, err := bufio.NewReader(client).ReadString('\n')
		<-done
		if err != nil {
			t.Fatalf("read reply: %v", err)
		}
		return line
	}
	release := brokerapi.Request{Op: brokerapi.OpServiceRelease, Service: &brokerapi.ServiceRequest{Connection: "app-db", Capability: make([]byte, 32)}}
	if out := ask(release); !strings.Contains(out, `"ok":true`) || !strings.Contains(out, "APP_DB") {
		t.Fatalf("the service's release = %s", out)
	}
	if out := ask(brokerapi.Request{Op: brokerapi.OpSecretList}); strings.Contains(out, `"ok":true`) {
		t.Fatalf("a service was served another request: %s", out)
	}
	sys.proc.exe = filepath.Join(os.Getenv("SystemRoot"), "System32", "cmd.exe")
	if out := ask(release); strings.Contains(out, `"ok":true`) {
		t.Fatalf("a process running another image was released the secret: %s", out)
	}
	sys.proc.exe = r.exe
	user = sidAlice // the pid was reused: the connection's token is a person's
	if out := ask(release); strings.Contains(out, `"ok":true`) {
		t.Fatalf("a client whose token is not the process's was released the secret: %s", out)
	}
}
