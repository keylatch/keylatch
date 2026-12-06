//go:build linux

package brokerd

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/keylatch/keylatch/internal/audit"
	"github.com/keylatch/keylatch/internal/brokerapi"
	"github.com/keylatch/keylatch/internal/callerkind"
	"github.com/keylatch/keylatch/internal/control"
	"github.com/keylatch/keylatch/internal/registry"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

var svcCanary = "canary" + "-service-" + "c4d1"

type svcRig struct {
	h     *harness
	units *fakeUnits
	uid   uint32
}

func newSvcRig(t *testing.T) *svcRig {
	t.Helper()
	units := &fakeUnits{info: map[string]UnitInfo{
		"app.service": {FragmentPath: "/etc/systemd/system/app.service", ExecStart: "{ path=/usr/bin/app }", SHA256: strings.Repeat("a1", 32)},
		"tmp.service": {Transient: true, ExecStart: "{ path=/bin/true }", SHA256: strings.Repeat("b2", 32)},
	}}
	h := newHarness(t, func(c *Config) { c.Units = units })
	r := &svcRig{h: h, units: units, uid: 1000}
	p, err := h.srv.partition(context.Background(), r.uid)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.store.Put(context.Background(), "app-db/value", []byte(svcCanary)); err != nil {
		t.Fatal(err)
	}
	return r
}

func (r *svcRig) enroll(t *testing.T, mutate func(*brokerapi.ServiceRequest)) brokerapi.Response {
	t.Helper()
	sr := &brokerapi.ServiceRequest{Connection: "app-db", Units: []string{"app.service"}, Scope: "system"}
	if mutate != nil {
		mutate(sr)
	}
	return r.h.send(t, r.uid, r.h.proven(t, r.uid, brokerapi.Request{Op: brokerapi.OpServiceEnroll, Service: sr}))
}

func (r *svcRig) release(t *testing.T, uid uint32, cgroup string, capability []byte, res callerkind.Result) brokerapi.Response {
	t.Helper()
	return r.h.sendAs(t, peerAs(uid, cgroup), res, brokerapi.Request{Op: brokerapi.OpServiceRelease, Service: &brokerapi.ServiceRequest{Connection: "app-db", Capability: capability}})
}

func TestEnrollNeedsPresence(t *testing.T) {
	r := newSvcRig(t)
	resp := r.h.send(t, r.uid, brokerapi.Request{Op: brokerapi.OpServiceEnroll, Service: &brokerapi.ServiceRequest{Connection: "app-db", Units: []string{"app.service"}, Scope: "system"}})
	if resp.OK || resp.Code != brokerapi.CodePresenceRequired {
		t.Fatalf("enroll without a proof = %+v", resp)
	}
	agent := callerkind.Result{Kind: callerkind.Agent}
	req := r.h.proven(t, r.uid, brokerapi.Request{Op: brokerapi.OpServiceEnroll, Service: &brokerapi.ServiceRequest{Connection: "app-db", Units: []string{"app.service"}, Scope: "system"}})
	if resp := r.h.sendAs(t, peerAs(r.uid, ""), agent, req); resp.OK {
		t.Fatal("an agent enrolled a unit")
	}
	if len(r.units.calls) != 0 {
		t.Fatalf("the refusals inspected units: %v", r.units.calls)
	}
}

func TestServiceEnrollRecordsHashes(t *testing.T) {
	r := newSvcRig(t)
	resp := r.enroll(t, nil)
	if !resp.OK || resp.Service == nil || len(resp.Service.Capability) != 32 {
		t.Fatalf("enroll = %+v", resp)
	}
	e, ok := r.h.srv.services().get(r.uid, "app-db")
	if !ok || len(e.Units) != 1 || e.Units[0].SHA256 != strings.Repeat("a1", 32) || e.Units[0].ExecStart != "{ path=/usr/bin/app }" || e.Owner != r.uid || e.Scope != "system" {
		t.Fatalf("enrollment = %+v", e)
	}
	// The capability is stored only as a keyed hash.
	raw, err := os.ReadFile(filepath.Join(r.h.state, "services.json"))
	if err != nil {
		t.Fatal(err)
	}
	cap := resp.Service.Capability
	for _, enc := range []string{string(cap), hex.EncodeToString(cap), base64.StdEncoding.EncodeToString(cap), svcCanary} {
		if strings.Contains(string(raw), enc) {
			t.Fatalf("services.json holds the capability or the value: %s", raw)
		}
	}
	if e.CapHash == "" {
		t.Fatal("no capability hash")
	}
	if n := r.h.rec.count(audit.ActionServiceEnroll); n != 2 { // the intent, then the outcome
		t.Fatalf("%d enroll events", n)
	}
	b, _ := json.Marshal(r.h.rec.events)
	if strings.Contains(string(b), svcCanary) || strings.Contains(string(b), hex.EncodeToString(cap)) {
		t.Fatalf("audit holds a secret: %s", b)
	}

	// Refusals: a transient unit, an unknown unit, a missing connection, a unit without a file.
	if resp := r.enroll(t, func(s *brokerapi.ServiceRequest) { s.Units = []string{"tmp.service"} }); resp.OK || !strings.Contains(resp.Error, "transient") {
		t.Fatalf("transient enroll = %+v", resp)
	}
	if resp := r.enroll(t, func(s *brokerapi.ServiceRequest) { s.Units = []string{"tmp.service"}; s.AllowTransient = true }); !resp.OK {
		t.Fatalf("--allow-transient enroll = %+v", resp)
	}
	if resp := r.enroll(t, func(s *brokerapi.ServiceRequest) { s.Units = []string{"ghost.service"} }); resp.OK {
		t.Fatal("an unknown unit was enrolled")
	}
	if resp := r.enroll(t, func(s *brokerapi.ServiceRequest) { s.Connection = "nothing-stored" }); resp.OK || resp.Code != brokerapi.CodeNotFound {
		t.Fatalf("missing connection = %+v", resp)
	}
	r.units.info["nofile.service"] = UnitInfo{ExecStart: "x", SHA256: "x"}
	if resp := r.enroll(t, func(s *brokerapi.ServiceRequest) { s.Units = []string{"nofile.service"} }); resp.OK {
		t.Fatal("a unit with no file was enrolled")
	}
	r.units.err = errors.New("no D-Bus")
	if resp := r.enroll(t, nil); resp.OK {
		t.Fatal("enrolled without being able to inspect")
	}
}

func TestServiceReleaseInEnrolledUnit(t *testing.T) {
	r := newSvcRig(t)
	cap := r.enroll(t, nil).Service.Capability
	resp := r.release(t, 1000, "/system.slice/app.service", cap, host)
	if !resp.OK || resp.Service == nil || len(resp.Service.Env) != 1 || string(resp.Service.Env[0].Value) != svcCanary || resp.Service.Env[0].Name != "APP_DB" {
		t.Fatalf("release = %+v", resp)
	}
	ev, ok := r.h.rec.last(audit.ActionRelease)
	if !ok || ev.Extra["unit"] != "app.service" || ev.Extra["caller_kind"] != "service" || ev.Extra["connection"] != "app-db" {
		t.Fatalf("release event = %+v", ev)
	}
	b, _ := json.Marshal(ev)
	if strings.Contains(string(b), svcCanary) {
		t.Fatal("the release event holds the value")
	}

	// A system account outside the broker's user range is served for this one request only.
	h2 := r.h
	srv := h2.srv
	srv.cfg.Identify = func(control.Conn) (*Identity, error) {
		return &Identity{UID: 33, PID: 4242, Start: "1", Cgroup: "/system.slice/app.service", pin: okPin{}}, nil
	}
	call, stop := h2.serve(t)
	defer stop()
	var out brokerapi.Response
	call(brokerapi.Request{Op: brokerapi.OpServiceRelease, Service: &brokerapi.ServiceRequest{Connection: "app-db", Capability: cap}}, &out)
	if !out.OK || out.Service == nil || string(out.Service.Env[0].Value) != svcCanary {
		t.Fatalf("a service account's release = %+v", out)
	}
	var denied control.Response
	call(brokerapi.Request{Op: brokerapi.OpSecretList}, &denied)
	if denied.Code != control.CodeRefused || !strings.Contains(denied.Error, "may not use the broker") {
		t.Fatalf("any other request from that account = %+v", denied)
	}
	call(map[string]any{"op": "service.release", "bogus": 1}, &denied)
	if denied.Code != control.CodeRefused {
		t.Fatalf("a malformed release = %+v", denied)
	}
}

func TestServiceDeniedFromShell(t *testing.T) {
	r := newSvcRig(t)
	cap := r.enroll(t, nil).Service.Capability
	for name, cg := range map[string]string{
		"a login session": "/user.slice/user-1000.slice/session-3.scope",
		"the root slice":  "/",
		"a user manager":  "/user.slice/user-1000.slice/user@1000.service",
		"another unit":    "/system.slice/other.service",
	} {
		resp := r.release(t, 1000, cg, cap, host)
		if resp.OK || resp.Service != nil || strings.Contains(resp.Error, "unit") && strings.Contains(resp.Error, "enrolled") {
			t.Errorf("%s: %+v", name, resp)
		}
	}
	if resp := r.release(t, 1000, "/system.slice/app.service", append([]byte(nil), make([]byte, 32)...), host); resp.OK {
		t.Fatal("a wrong capability released the secret")
	}
	if resp := r.release(t, 1000, "/system.slice/app.service", cap, callerkind.Result{Kind: callerkind.Agent}); resp.OK {
		t.Fatal("an agent was released the secret")
	}
	// Six refusals, four distinct reasons: repeats of a reason are recorded once.
	if n := r.h.rec.count(audit.ActionSecurityBlock); n != 4 {
		t.Fatalf("%d security.block events for 4 distinct refusals", n)
	}
	for _, e := range r.h.rec.events {
		if e.Action == audit.ActionRelease {
			t.Fatal("a release was recorded for a refusal")
		}
	}
}

func TestServiceDeniedTransient(t *testing.T) {
	r := newSvcRig(t)
	cap := r.enroll(t, nil).Service.Capability
	// The unit was enrolled as a file unit and is now transient (systemd-run replaced it).
	r.units.info["app.service"] = UnitInfo{Transient: true, ExecStart: "{ path=/usr/bin/app }", SHA256: strings.Repeat("a1", 32)}
	if resp := r.release(t, 1000, "/system.slice/app.service", cap, host); resp.OK {
		t.Fatal("a transient unit received the secret")
	}
}

func TestServiceTransientProbeAllowed(t *testing.T) {
	r := newSvcRig(t)
	cap := r.enroll(t, func(s *brokerapi.ServiceRequest) { s.Units = []string{"tmp.service"}; s.AllowTransient = true }).Service.Capability
	if resp := r.release(t, 1000, "/system.slice/tmp.service", cap, host); !resp.OK {
		t.Fatalf("an enrolled transient unit = %+v", resp)
	}
}

func TestServiceDeniedEditedUnit(t *testing.T) {
	r := newSvcRig(t)
	cap := r.enroll(t, nil).Service.Capability
	edited := r.units.info["app.service"]
	edited.SHA256 = strings.Repeat("ff", 32)
	r.units.info["app.service"] = edited
	if resp := r.release(t, 1000, "/system.slice/app.service", cap, host); resp.OK {
		t.Fatal("an edited unit received the secret")
	}
	edited.SHA256 = strings.Repeat("a1", 32)
	edited.ExecStart = "{ path=/usr/bin/evil }"
	r.units.info["app.service"] = edited
	if resp := r.release(t, 1000, "/system.slice/app.service", cap, host); resp.OK {
		t.Fatal("a unit with another ExecStart received the secret")
	}
	r.units.err = errors.New("D-Bus is gone")
	if resp := r.release(t, 1000, "/system.slice/app.service", cap, host); resp.OK {
		t.Fatal("a unit that cannot be inspected received the secret")
	}
	// Doctor sees the same change.
	r.units.err = nil
	list := r.h.send(t, r.uid, brokerapi.Request{Op: brokerapi.OpServiceList, Service: &brokerapi.ServiceRequest{}})
	if !list.OK || len(list.Service.Services) != 1 || !list.Service.Services[0].Changed || !strings.Contains(list.Service.Services[0].Detail, "ExecStart") {
		t.Fatalf("list = %+v", list)
	}
	if b, _ := json.Marshal(list); strings.Contains(string(b), hex.EncodeToString(cap)) {
		t.Fatal("the list holds the capability")
	}
}

// A user-scope blob decrypts for the user and yields only the capability. Held
// by an agent outside the unit it releases nothing.
func TestUserBlobUselessOutsideUnit(t *testing.T) {
	r := newSvcRig(t)
	cap := r.enroll(t, func(s *brokerapi.ServiceRequest) { s.Scope = "user" }).Service.Capability
	for name, cg := range map[string]string{
		"a shell in a login session": "/user.slice/user-1000.slice/session-4.scope",
		"a transient scope":          "/user.slice/user-1000.slice/user@1000.service/app.slice/run-r1.scope",
		"another user unit":          "/user.slice/user-1000.slice/user@1000.service/app.slice/other.service",
	} {
		if resp := r.release(t, 1000, cg, cap, host); resp.OK || resp.Service != nil {
			t.Errorf("%s was released the secret: %+v", name, resp)
		}
	}
	agent := callerkind.Result{Kind: callerkind.Agent}
	if resp := r.release(t, 1000, "/user.slice/user-1000.slice/user@1000.service/app.slice/app.service", cap, agent); resp.OK {
		t.Fatal("an agent holding the capability was released the secret")
	}
}

func TestServiceScopesAndRevoke(t *testing.T) {
	r := newSvcRig(t)
	// A user-scope enrollment is released only to that user's own manager.
	cap := r.enroll(t, func(s *brokerapi.ServiceRequest) { s.Scope = "user" }).Service.Capability
	user := "/user.slice/user-1000.slice/user@1000.service/app.slice/app.service"
	if resp := r.release(t, 1000, user, cap, host); !resp.OK {
		t.Fatalf("user unit = %+v", resp)
	}
	if resp := r.release(t, 1001, user, cap, host); resp.OK {
		t.Fatal("another user's process received the secret")
	}
	if resp := r.release(t, 1000, "/system.slice/app.service", cap, host); resp.OK {
		t.Fatal("a system unit received a user-scope secret")
	}
	if got := r.units.calls[len(r.units.calls)-1]; !strings.HasPrefix(got, "user:") {
		t.Fatalf("inspection scope = %s", got)
	}

	// Revoking one unit leaves the others; revoking the last removes the enrollment.
	cap = r.enroll(t, func(s *brokerapi.ServiceRequest) {
		s.Units = []string{"app.service", "tmp.service"}
		s.AllowTransient = true
	}).Service.Capability
	revoke := func(unit string) brokerapi.Response {
		return r.h.send(t, r.uid, r.h.proven(t, r.uid, brokerapi.Request{Op: brokerapi.OpServiceRevoke, Service: &brokerapi.ServiceRequest{Connection: "app-db", Unit: unit}}))
	}
	if resp := revoke("tmp.service"); !resp.OK {
		t.Fatalf("revoke = %+v", resp)
	}
	if resp := r.release(t, 1000, "/system.slice/tmp.service", cap, host); resp.OK {
		t.Fatal("a revoked unit received the secret")
	}
	if resp := r.release(t, 1000, "/system.slice/app.service", cap, host); !resp.OK {
		t.Fatalf("the remaining unit = %+v", resp)
	}
	if resp := revoke("tmp.service"); resp.OK {
		t.Fatal("revoking twice succeeded")
	}
	if resp := revoke(""); !resp.OK {
		t.Fatalf("revoke all = %+v", resp)
	}
	if _, ok := r.h.srv.services().get(r.uid, "app-db"); ok {
		t.Fatal("the enrollment survived revoking every unit")
	}
	if resp := r.h.send(t, r.uid, brokerapi.Request{Op: brokerapi.OpServiceRevoke, Service: &brokerapi.ServiceRequest{Connection: "app-db"}}); resp.OK {
		t.Fatal("revoke without a proof")
	}
	if n := r.h.rec.count(audit.ActionServiceRevoke); n != 2 {
		t.Fatalf("%d revoke events", n)
	}
	if resp := r.h.send(t, 1001, r.h.proven(t, 1001, brokerapi.Request{Op: brokerapi.OpServiceRevoke, Service: &brokerapi.ServiceRequest{Connection: "app-db"}})); resp.OK {
		t.Fatal("another user revoked")
	}
}

func TestSystemctlInspector(t *testing.T) {
	files := map[string]string{"/etc/app.service": "[Service]\nExecStart=/bin/app\n", "/etc/app.service.d/o.conf": "[Service]\nEnvironment=A=1\n"}
	var seen []string
	in := systemctlInspector{
		run: func(_ context.Context, args ...string) ([]byte, error) {
			seen = args
			return []byte("Transient=no\nFragmentPath=/etc/app.service\nDropInPaths=/etc/app.service.d/o.conf\nExecStart={ path=/bin/app ; argv[]=/bin/app ; ignore_errors=no }\n"), nil
		},
		readFile: func(p string) ([]byte, error) {
			if b, ok := files[p]; ok {
				return []byte(b), nil
			}
			return nil, os.ErrNotExist
		},
		hashProgram: func(string) (string, error) { return "00ff", nil },
	}
	info, err := in.Inspect(context.Background(), "system", 1000, "app.service")
	if err != nil || info.Transient || info.FragmentPath != "/etc/app.service" || len(info.DropIns) != 1 || info.SHA256 == "" || !strings.Contains(info.ExecStart, "/bin/app") {
		t.Fatalf("info = %+v %v", info, err)
	}
	if strings.Contains(strings.Join(seen, " "), "--user") {
		t.Fatalf("system scope args = %v", seen)
	}
	// The unit follows "--", so a name can never be read as an option.
	if n := len(seen); n < 2 || seen[n-2] != "--" || seen[n-1] != "app.service" {
		t.Fatalf("the unit is not after --: %v", seen)
	}
	first := info.SHA256
	files["/etc/app.service.d/o.conf"] = "[Service]\nEnvironment=A=2\n"
	if again, _ := in.Inspect(context.Background(), "system", 1000, "app.service"); again.SHA256 == first {
		t.Fatal("a drop-in change must change the digest")
	}
	if _, err := in.Inspect(context.Background(), "user", 1234, "app.service"); err != nil || strings.Join(seen, " ") == "" || !strings.Contains(strings.Join(seen, " "), "--user --machine=1234@.host") {
		t.Fatalf("user scope args = %v %v", seen, err)
	}
	delete(files, "/etc/app.service")
	if _, err := in.Inspect(context.Background(), "system", 1000, "app.service"); err == nil {
		t.Fatal("an unreadable unit file must be an error")
	}
	bad := systemctlInspector{run: func(context.Context, ...string) ([]byte, error) { return []byte("FragmentPath=/x\n"), nil }}
	if _, err := bad.Inspect(context.Background(), "system", 0, "a.service"); err == nil {
		t.Fatal("no Transient property must be an error")
	}
	failing := systemctlInspector{run: func(context.Context, ...string) ([]byte, error) { return nil, errors.New("boom") }}
	if _, err := failing.Inspect(context.Background(), "system", 0, "a.service"); err == nil {
		t.Fatal("a systemctl failure must be an error")
	}
}

func TestUnitOfCgroup(t *testing.T) {
	cases := map[string]struct {
		unit string
		user bool
		ok   bool
	}{
		"/system.slice/app.service":                                         {"app.service", false, true},
		"/system.slice/app.service/sub":                                     {"app.service", false, true},
		"/user.slice/user-1000.slice/user@1000.service/app.slice/x.service": {"x.service", true, true},
		"/user.slice/user-1000.slice/user@1000.service":                     {"", false, false},
		"/user.slice/user-1000.slice/session-2.scope":                       {"", false, false},
		"": {"", false, false},
	}
	for cg, want := range cases {
		unit, user, ok := unitOfCgroup(cg)
		if unit != want.unit || user != want.user || ok != want.ok {
			t.Errorf("%q = %q %v %v, want %+v", cg, unit, user, ok, want)
		}
	}
	if envName("my-app.db") != "MY_APP_DB" {
		t.Fatal(envName("my-app.db"))
	}
}

func TestServiceReleaseUsesTheProviderContract(t *testing.T) {
	r := newSvcRig(t)
	p, _ := r.h.srv.partition(context.Background(), r.uid)
	ctx := context.Background()
	s := storeSecrets{p.store}
	if err := registry.Register(registry.ConnectionTemplate{
		Provider: "svc-demo", DisplayName: "Service demo", Category: "ai",
		InjectionRules: []registry.InjectionRule{{EnvVar: "SVC_DEMO_KEY", Source: "api_key"}},
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.serviceEnv(ctx, "svc-demo"); err == nil {
		t.Fatal("a provider connection with no stored field must fail")
	}
	if _, err := p.store.Put(ctx, "default/ai/svc-demo/api_key", []byte(svcCanary+"-ai")); err != nil {
		t.Fatal(err)
	}
	env, err := s.serviceEnv(ctx, "svc-demo")
	if err != nil || len(env) != 1 || env[0].Name != "SVC_DEMO_KEY" || string(env[0].Value) != svcCanary+"-ai" {
		t.Fatalf("env = %+v %v", env, err)
	}
	if _, err := s.credentialPaths(ctx, "missing"); err == nil {
		t.Fatal("missing connection")
	}
}

func TestServiceEnrollmentsAreKeyedByOwner(t *testing.T) {
	r := newSvcRig(t)
	other := uint32(2000)
	p, err := r.h.srv.partition(context.Background(), other)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.store.Put(context.Background(), "app-db/value", []byte(svcCanary+"-other")); err != nil {
		t.Fatal(err)
	}
	mine := r.enroll(t, nil).Service.Capability
	sr := &brokerapi.ServiceRequest{Connection: "app-db", Units: []string{"app.service"}, Scope: "system"}
	theirs := r.h.send(t, other, r.h.proven(t, other, brokerapi.Request{Op: brokerapi.OpServiceEnroll, Service: sr}))
	if !theirs.OK {
		t.Fatalf("second user's enroll = %+v", theirs)
	}
	// Neither enrollment replaced the other: each capability releases its
	// owner's value, and not the other's.
	got := r.release(t, 1000, "/system.slice/app.service", mine, host)
	if !got.OK || string(got.Service.Env[0].Value) != svcCanary {
		t.Fatalf("first user's release = %+v", got)
	}
	got = r.release(t, other, "/system.slice/app.service", theirs.Service.Capability, host)
	if !got.OK || string(got.Service.Env[0].Value) != svcCanary+"-other" {
		t.Fatalf("second user's release = %+v", got)
	}
	if got := r.release(t, other, "/system.slice/app.service", make([]byte, 32), host); got.OK {
		t.Fatal("an unknown capability released a value")
	}
	// Revoking one leaves the other.
	rev := r.h.proven(t, other, brokerapi.Request{Op: brokerapi.OpServiceRevoke, Service: &brokerapi.ServiceRequest{Connection: "app-db"}})
	if resp := r.h.send(t, other, rev); !resp.OK {
		t.Fatalf("revoke = %+v", resp)
	}
	if got := r.release(t, 1000, "/system.slice/app.service", mine, host); !got.OK {
		t.Fatalf("revoking another user's enrollment removed this one: %+v", got)
	}
	if got := r.release(t, other, "/system.slice/app.service", theirs.Service.Capability, host); got.OK {
		t.Fatal("a revoked enrollment still releases")
	}
}

func TestServiceStoreRekeysOldRecords(t *testing.T) {
	dir := t.TempDir()
	old := `{"app-db":{"connection":"app-db","scope":"system","owner":1000,"cap_hash":"x","units":[{"unit":"a.service"}]}}`
	if err := os.WriteFile(filepath.Join(dir, "services.json"), []byte(old), 0o600); err != nil {
		t.Fatal(err)
	}
	s := newServiceStore(dir, nil)
	if _, ok := s.get(1000, "app-db"); !ok {
		t.Fatal("a record keyed by connection alone was lost")
	}
	if _, ok := s.get(1001, "app-db"); ok {
		t.Fatal("another user sees it")
	}
}

func TestRefusedReleasesAreRecordedOncePerInterval(t *testing.T) {
	r := newSvcRig(t)
	cap := r.enroll(t, nil).Service.Capability
	for i := 0; i < 50; i++ {
		if resp := r.release(t, 1000, "/user.slice/session-1.scope", cap, host); resp.OK {
			t.Fatal("a shell was released the value")
		}
	}
	if n := r.h.rec.count(audit.ActionSecurityBlock); n != 1 {
		t.Fatalf("%d security.block events for 50 identical refusals", n)
	}
	// Another reason is its own refusal and is recorded at once.
	if resp := r.release(t, 1000, "/system.slice/app.service", make([]byte, 32), host); resp.OK {
		t.Fatal("a wrong capability released a value")
	}
	if n := r.h.rec.count(audit.ActionSecurityBlock); n != 2 {
		t.Fatalf("%d events after a different refusal", n)
	}
	// After the interval the next one is written and counts the skipped ones.
	*r.h.now = r.h.now.Add(denyEvery + time.Second)
	r.release(t, 1000, "/user.slice/session-1.scope", cap, host)
	ev, _ := r.h.rec.last(audit.ActionSecurityBlock)
	signals, _ := ev.Extra["signals"].([]string)
	if len(signals) != 2 || !strings.Contains(signals[1], "49 similar") {
		t.Fatalf("signals = %v", signals)
	}
}

func TestDenyLimiterBoundsItsMemory(t *testing.T) {
	var l denyLimiter
	now := time.Unix(1_800_000_000, 0)
	for i := 0; i < 3000; i++ {
		l.allow(fmt.Sprintf("c%d", i), now)
	}
	if len(l.last) > 1025 {
		t.Fatalf("the limiter holds %d keys", len(l.last))
	}
}

// Where a release proves its enrollment with a capability, enrolling again
// replaces the connection's units; where it names the service by account and
// program, enrolling a unit replaces only that unit and keeps the others.
func TestServiceStoreKeepsTheOtherUnitsWhenAsked(t *testing.T) {
	s := newServiceStore(t.TempDir(), nil)
	one := Enrollment{Connection: "app-db", Owner: 7, Units: []unitRecord{{Unit: "a.service", SHA256: "1"}}}
	two := Enrollment{Connection: "app-db", Owner: 7, Units: []unitRecord{{Unit: "b.service", SHA256: "2"}}}
	again := Enrollment{Connection: "app-db", Owner: 7, Units: []unitRecord{{Unit: "a.service", SHA256: "3"}}}
	units := func() map[string]string {
		got := map[string]string{}
		e, _ := s.get(7, "app-db")
		for _, u := range e.Units {
			got[u.Unit] = u.SHA256
		}
		return got
	}
	for _, e := range []Enrollment{one, two, again} {
		if err := s.put(e, true); err != nil {
			t.Fatal(err)
		}
	}
	if got := units(); len(got) != 2 || got["a.service"] != "3" || got["b.service"] != "2" {
		t.Fatalf("units kept = %v, want a.service replaced and b.service kept", got)
	}
	if err := s.put(two, false); err != nil {
		t.Fatal(err)
	}
	if got := units(); len(got) != 1 || got["b.service"] != "2" {
		t.Fatalf("units replaced = %v, want b.service alone", got)
	}
}

func TestSystemctlInspectorPinsTheProgramTheUnitRuns(t *testing.T) {
	prog := filepath.Join(t.TempDir(), "app")
	require.NoError(t, os.WriteFile(prog, []byte("program v1"), 0o755))
	in := systemctlInspector{
		run: func(context.Context, ...string) ([]byte, error) {
			return []byte("Transient=no\nFragmentPath=/etc/app.service\nExecStart={ path=" + prog + " ; argv[]=" + prog + " --serve ; ignore_errors=no }\n"), nil
		},
		readFile: func(string) ([]byte, error) { return []byte("[Service]\n"), nil },
	}
	first, err := in.Inspect(context.Background(), "system", 1000, "app.service")
	require.NoError(t, err)
	assert.Equal(t, prog, first.BinaryPath)
	assert.Equal(t, hex.EncodeToString(sha256Of("program v1")), first.BinarySHA256)

	require.NoError(t, os.WriteFile(prog, []byte("program v2"), 0o755))
	second, err := in.Inspect(context.Background(), "system", 1000, "app.service")
	require.NoError(t, err)
	assert.NotEqual(t, first.BinarySHA256, second.BinarySHA256)
	assert.NotEqual(t, first.SHA256, second.SHA256, "the unit digest covers the program")

	require.NoError(t, os.Remove(prog))
	_, err = in.Inspect(context.Background(), "system", 1000, "app.service")
	require.Error(t, err, "a program that cannot be read is not enrolled")

	// A link at the program's own name is followed to the file it names, once.
	real := filepath.Join(t.TempDir(), "real")
	require.NoError(t, os.WriteFile(real, []byte("program v1"), 0o755))
	if err := os.Symlink(real, prog); err == nil {
		linked, err := in.Inspect(context.Background(), "system", 1000, "app.service")
		require.NoError(t, err)
		assert.Equal(t, first.BinarySHA256, linked.BinarySHA256)
	}
}

func TestServiceDeniedWhenTheProgramItRunsChanged(t *testing.T) {
	r := newSvcRig(t)
	pinned := r.units.info["app.service"]
	pinned.BinaryPath, pinned.BinarySHA256 = "/usr/bin/app", strings.Repeat("c3", 32)
	r.units.info["app.service"] = pinned
	cap := r.enroll(t, nil).Service.Capability
	if resp := r.release(t, 1000, "/system.slice/app.service", cap, host); !resp.OK {
		t.Fatalf("the unit as enrolled was refused: %+v", resp)
	}
	swapped := pinned
	swapped.BinarySHA256 = strings.Repeat("d4", 32)
	r.units.info["app.service"] = swapped
	resp := r.release(t, 1000, "/system.slice/app.service", cap, host)
	if resp.OK {
		t.Fatal("a unit whose program was replaced received the secret")
	}
	ev, ok := r.h.rec.last(audit.ActionSecurityBlock)
	require.True(t, ok, "the refusal is audited")
	assert.Contains(t, fmt.Sprint(ev.Extra), "a program it runs")
	list := r.h.send(t, r.uid, brokerapi.Request{Op: brokerapi.OpServiceList, Service: &brokerapi.ServiceRequest{}})
	require.True(t, list.OK)
	assert.True(t, list.Service.Services[0].Changed)
}

func sha256Of(s string) []byte { h := sha256.Sum256([]byte(s)); return h[:] }

// show is a systemctl reply for a unit with the properties the inspector asks for.
func showReply(lines ...string) func(context.Context, ...string) ([]byte, error) {
	return func(context.Context, ...string) ([]byte, error) {
		return []byte("Transient=no\nFragmentPath=/etc/app.service\nPrivateMounts=no\n" + strings.Join(lines, "\n") + "\n"), nil
	}
}

func fileOf(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "prog")
	require.NoError(t, os.WriteFile(p, []byte(body), 0o755))
	return p
}

func TestSystemctlInspectorPinsEveryProgramTheUnitRuns(t *testing.T) {
	start, pre, post, reload, stop := fileOf(t, "start"), fileOf(t, "pre"), fileOf(t, "post"), fileOf(t, "reload"), fileOf(t, "stop")
	cmd := func(p string) string { return "{ path=" + p + " ; argv[]=" + p + " ; ignore_errors=no }" }
	in := systemctlInspector{
		run: showReply(
			"ExecStart="+cmd(start),
			"ExecStartPre="+cmd(pre)+" "+cmd(post), // two commands in one value
			"ExecStartPost="+cmd(post),
			"ExecReload="+cmd(reload),
			"ExecStop="+cmd(stop),
		),
		readFile: func(string) ([]byte, error) { return []byte("[Service]\n"), nil },
	}
	info, err := in.Inspect(context.Background(), "system", 1000, "app.service")
	require.NoError(t, err)
	var got []string
	for _, p := range info.Programs {
		got = append(got, p.Path)
	}
	assert.ElementsMatch(t, []string{start, pre, post, reload, stop}, got)
	assert.Equal(t, start, info.BinaryPath, "the main program is ExecStart's")
}

func TestSystemctlInspectorFailsClosedOnACommandItCannotRead(t *testing.T) {
	in := systemctlInspector{
		run:      showReply("ExecStart={ argv[]=/bin/x ; ignore_errors=no }"),
		readFile: func(string) ([]byte, error) { return []byte("[Service]\n"), nil },
	}
	_, err := in.Inspect(context.Background(), "system", 1000, "app.service")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "could not be read")

	in.run = showReply("ExecStart=", "ExecStartPre=garbage")
	_, err = in.Inspect(context.Background(), "system", 1000, "app.service")
	require.Error(t, err, "an Exec line that is not empty and has no path")
}

func TestSystemctlInspectorRefusesAUnitWithAFileSystemOfItsOwn(t *testing.T) {
	prog := fileOf(t, "x")
	for _, set := range []string{"RootDirectory=/srv/jail", "RootImage=/var/img.raw", "MountImages=/a.img:/mnt", "PrivateMounts=yes"} {
		in := systemctlInspector{
			run:      showReply("ExecStart={ path="+prog+" ; argv[]="+prog+" ; ignore_errors=no }", set),
			readFile: func(string) ([]byte, error) { return []byte("[Service]\n"), nil },
		}
		_, err := in.Inspect(context.Background(), "system", 1000, "app.service")
		require.Error(t, err, set)
		assert.Contains(t, err.Error(), "cannot be enrolled", set)
		assert.Contains(t, err.Error(), strings.SplitN(set, "=", 2)[0], set)
	}
}

func TestSystemctlInspectorIgnoresWhatChangesWhenTheUnitRestarts(t *testing.T) {
	prog := fileOf(t, "x")
	first := "{ path=" + prog + " ; argv[]=" + prog + " --serve ; ignore_errors=no ; start_time=[n/a] ; stop_time=[n/a] ; pid=0 ; code=(null) ; status=0/0 }"
	restarted := "{ path=" + prog + " ; argv[]=" + prog + " --serve ; ignore_errors=no ; start_time=[Sat 2026-12-05 10:00:01 UTC] ; stop_time=[n/a] ; pid=4711 ; code=(null) ; status=0/0 }"
	read := func(string) ([]byte, error) { return []byte("[Service]\n"), nil }
	a, err := systemctlInspector{run: showReply("ExecStart=" + first), readFile: read}.Inspect(context.Background(), "system", 1000, "app.service")
	require.NoError(t, err)
	b, err := systemctlInspector{run: showReply("ExecStart=" + restarted), readFile: read}.Inspect(context.Background(), "system", 1000, "app.service")
	require.NoError(t, err)
	assert.Equal(t, a.ExecStart, b.ExecStart)
	assert.Equal(t, a.SHA256, b.SHA256)
	assert.NotContains(t, b.ExecStart, "pid=")
	assert.Contains(t, b.ExecStart, "--serve", "the arguments are still part of it")
}

func TestHashProgramStreamsAndRefusesWhatIsNotARegularFile(t *testing.T) {
	p := fileOf(t, "program v1")
	sum, err := hashProgram(p)
	require.NoError(t, err)
	assert.Equal(t, hex.EncodeToString(sha256Of("program v1")), sum)
	_, err = hashProgram(filepath.Dir(p))
	require.Error(t, err)
}

func withClosed(t *testing.T, closed func(string) bool) {
	t.Helper()
	old := programsClosed
	programsClosed = closed
	t.Cleanup(func() { programsClosed = old })
}

func execLine(path, argv string, ignore bool) string {
	flag := "no"
	if ignore {
		flag = "yes"
	}
	return "{ path=" + path + " ; argv[]=" + argv + " ; ignore_errors=" + flag + " ; start_time=[n/a] ; pid=0 ; status=0/0 }"
}

func inspectWith(t *testing.T, lines ...string) (UnitInfo, error) {
	t.Helper()
	return systemctlInspector{run: showReply(lines...), readFile: func(string) ([]byte, error) { return []byte("[Service]\n"), nil }}.Inspect(context.Background(), "system", 1000, "app.service")
}

func TestOnlyProgramsAUserCouldReplaceArePinnedAroundExecStart(t *testing.T) {
	start, system, userScript, hook := fileOf(t, "start"), fileOf(t, "sh"), fileOf(t, "pre"), fileOf(t, "post")
	withClosed(t, func(p string) bool { return p == system })
	info, err := inspectWith(t,
		"ExecStart="+execLine(start, start, false),
		"ExecStartPre="+execLine(system, system+" -c true", false)+" "+execLine(userScript, userScript, false),
		"ExecStop="+execLine(system, system+" -c true", false),
		"ExecStartPost="+execLine(hook, hook, false),
	)
	require.NoError(t, err)
	var got []string
	for _, p := range info.Programs {
		got = append(got, p.Path)
	}
	assert.ElementsMatch(t, []string{start, userScript, hook}, got, "the system shell is not pinned, so a package upgrade does not deny the secret")
}

func TestEveryExecStartProgramIsPinnedEvenInASystemDirectory(t *testing.T) {
	a, b := fileOf(t, "a"), fileOf(t, "b")
	withClosed(t, func(string) bool { return true })
	info, err := inspectWith(t, "ExecStart="+execLine(a, a, false)+" "+execLine(b, b, false))
	require.NoError(t, err)
	assert.Len(t, info.Programs, 2)
	assert.Equal(t, a, info.BinaryPath)
}

func TestACommandWithAMinusWhoseProgramIsMissingIsSkipped(t *testing.T) {
	start, gone := fileOf(t, "start"), filepath.Join(t.TempDir(), "absent")
	withClosed(t, func(string) bool { return false })
	info, err := inspectWith(t, "ExecStart="+execLine(start, start, false), "ExecStartPre="+execLine(gone, gone, true))
	require.NoError(t, err)
	require.Len(t, info.Programs, 1)

	_, err = inspectWith(t, "ExecStart="+execLine(start, start, false), "ExecStartPre="+execLine(gone, gone, false))
	require.Error(t, err, "a program that must run and is missing is not enrolled")
}

func TestAnArgumentCannotAddAProgramToThePins(t *testing.T) {
	start, bogus := fileOf(t, "start"), fileOf(t, "bogus")
	withClosed(t, func(string) bool { return false })
	argv := start + " --opt } { path=" + bogus + " ; argv[]=x ; ignore_errors=no } path=" + bogus
	info, err := inspectWith(t, "ExecStart="+execLine(start, argv, false))
	require.NoError(t, err)
	require.Len(t, info.Programs, 1)
	assert.Equal(t, start, info.Programs[0].Path)
	assert.Contains(t, info.ExecStart, "--opt")

	cmds, ok := parseExecCommands(execLine("/a", "/a } x", false) + " " + execLine("/b", "/b", true))
	require.True(t, ok)
	require.Len(t, cmds, 2)
	assert.Equal(t, "/a } x", cmds[0].Argv)
	assert.True(t, cmds[1].IgnoreErrors)
	_, ok = parseExecCommands("{ path=/a }")
	assert.False(t, ok)
}

func TestAUnitWithoutAnExecStartProgramIsNotEnrolled(t *testing.T) {
	pre := fileOf(t, "pre")
	withClosed(t, func(string) bool { return false })
	_, err := inspectWith(t, "ExecStart=", "ExecStartPre="+execLine(pre, pre, false))
	require.Error(t, err)
	assert.Contains(t, err.Error(), "no ExecStart program")
	_, err = inspectWith(t)
	require.Error(t, err)
}
