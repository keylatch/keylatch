package brokerd

import (
	"crypto/sha1" //nolint:gosec // G505: the SID derivation Windows defines
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
	"testing"
	"unicode/utf16"
)

// sidOfName derives a per-service SID the way RtlCreateServiceSid does,
// independently of the production code: SHA-1 over the upper-cased name in
// UTF-16LE, read as five little-endian 32-bit words under S-1-5-80.
func sidOfName(name string) string {
	var raw []byte
	for _, u := range utf16.Encode([]rune(strings.ToUpper(name))) {
		raw = binary.LittleEndian.AppendUint16(raw, u)
	}
	sum := sha1.Sum(raw) //nolint:gosec // G401: see the import
	sid := "S" + "-1-5-80"
	for i := 0; i < 5; i++ {
		sid += fmt.Sprintf("-%d", binary.LittleEndian.Uint32(sum[4*i:]))
	}
	return sid
}

func TestServiceSIDFollowsRtlCreateServiceSid(t *testing.T) {
	for _, name := range []string{"keylatch", "KeyLatch-Probe", "TrustedInstaller", "a", "svc with space"} {
		if got, want := ServiceSID(name), sidOfName(name); got != want {
			t.Errorf("ServiceSID(%q) = %s, want %s", name, got, want)
		}
		if !isServiceSID(ServiceSID(name)) {
			t.Errorf("the SID of %q is not taken for a service SID", name)
		}
	}
	if ServiceSID("a") == ServiceSID("b") {
		t.Fatal("two services share a SID")
	}
}

func TestIsServiceSID(t *testing.T) {
	for sid, want := range map[string]bool{
		ServiceSID("keylatch"):    true,
		"S" + "-1-5-80-0":         false, // NT SERVICE\ALL SERVICES, a group every service is in
		"S" + "-1-5-80-1-2-3-4":   false,
		"S" + "-1-5-80-1-2-3-4-5": true,
		sidAlice:                  false,
		sidSystem:                 false,
		"S" + "-1-5-6":            false, // SERVICE, the logon group of every service
		"":                        false,
	} {
		if got := isServiceSID(sid); got != want {
			t.Errorf("isServiceSID(%q) = %v, want %v", sid, got, want)
		}
	}
}

func TestServiceSIDsOfAToken(t *testing.T) {
	probe, other := ServiceSID("probe"), ServiceSID("other")
	cases := map[string]struct {
		user   string
		groups []string
		want   []string
	}{
		"a virtual account is its own SID":           {probe, []string{"S" + "-1-5-6", "S" + "-1-5-80-0"}, []string{probe}},
		"a service SID in the groups":                {sidSystem, []string{"S" + "-1-5-6", probe}, []string{probe}},
		"in the account and the groups, once":        {probe, []string{probe}, []string{probe}},
		"two service SIDs":                           {probe, []string{other}, []string{probe, other}},
		"a person":                                   {sidAlice, []string{"S" + "-1-5-32-545", "S" + "-1-1-0"}, nil},
		"every service, which names no one service":  {sidSystem, []string{"S" + "-1-5-80-0"}, nil},
		"no groups":                                  {sidSystem, nil, nil},
		"a service SID that is not a service's hash": {sidSystem, []string{"S" + "-1-5-80-1-2-3"}, nil},
	}
	for name, tc := range cases {
		got := serviceSIDs(tc.user, tc.groups)
		if strings.Join(got, ",") != strings.Join(tc.want, ",") {
			t.Errorf("%s: %v, want %v", name, got, tc.want)
		}
	}
}

func TestScmName(t *testing.T) {
	for unit, want := range map[string]string{
		"keylatch-probe.service": "keylatch-probe",
		"a.service":              "a",
		"my.svc.service":         "my.svc",
	} {
		if got, ok := scmName(unit); !ok || got != want {
			t.Errorf("scmName(%q) = %q, %v", unit, got, ok)
		}
	}
	for _, unit := range []string{"", ".service", "app", "app.timer", `a\b.service`, "a/b.service", strings.Repeat("x", 300) + ".service"} {
		if got, ok := scmName(unit); ok {
			t.Errorf("scmName(%q) = %q, want a refusal", unit, got)
		}
	}
}

func TestCommandExe(t *testing.T) {
	for cmd, want := range map[string]string{
		`"C:\Program Files\App\app.exe" -run x`: `C:\Program Files\App\app.exe`,
		`"C:\App\app.exe"`:                      `C:\App\app.exe`,
		`C:\App\app.exe -run x`:                 `C:\App\app.exe`,
		`C:\Program Files\App\app.exe`:          `C:\Program Files\App\app.exe`,
		`C:\Program Files\App\APP.EXE /s`:       `C:\Program Files\App\APP.EXE`,
		`  C:\App\app.exe  `:                    `C:\App\app.exe`,
		`C:\App\app.exe.bak.exe -x`:             `C:\App\app.exe.bak.exe`,
		`C:\App\run -x`:                         `C:\App\run`,
		``:                                      ``,
	} {
		if got := commandExe(cmd); got != want {
			t.Errorf("commandExe(%q) = %q, want %q", cmd, got, want)
		}
	}
}

func TestSamePath(t *testing.T) {
	for _, tc := range []struct {
		a, b string
		want bool
	}{
		{`C:\Program Files\App\app.exe`, `c:\program files\app\APP.EXE`, true},
		{`C:\App\app.exe`, `C:/App/app.exe`, true},
		{`\\?\C:\App\app.exe`, `C:\App\app.exe`, true},
		{`C:\App\.\x\..\app.exe`, `C:\App\app.exe`, true},
		{`C:\App\app.exe`, `C:\App\other.exe`, false},
		{`C:\App\app.exe`, `C:\Apps\app.exe`, false},
		{``, ``, false},
		{`C:\App\app.exe`, ``, false},
	} {
		if got := samePath(tc.a, tc.b); got != tc.want {
			t.Errorf("samePath(%q, %q) = %v, want %v", tc.a, tc.b, got, tc.want)
		}
	}
}

const probeExe = `C:\Program Files\Probe\probe.exe`

func probeEnrollment(owner uint32, scope string, units ...unitRecord) Enrollment {
	return Enrollment{Connection: "app-db", Scope: scope, Owner: owner, Units: units}
}

func probeRecord(name string) unitRecord {
	return unitRecord{Unit: name + ".service", SID: ServiceSID(name), BinaryPath: `"` + probeExe + `" -service`, ExecStart: probeExe}
}

func TestMatchService(t *testing.T) {
	probe, other := probeRecord("probe"), probeRecord("other")
	caller := func(exe string, sids ...string) serviceCaller { return serviceCaller{Exe: exe, ServiceSIDs: sids} }

	e, rec, why := matchService([]Enrollment{probeEnrollment(1000, "system", probe)}, caller(probeExe, ServiceSID("probe")), samePath)
	if why != "" || rec.Unit != "probe.service" || e.Owner != 1000 {
		t.Fatalf("the enrolled service = %+v %+v %q", e, rec, why)
	}
	// The path and the SID are compared the way Windows spells them.
	if _, _, why := matchService([]Enrollment{probeEnrollment(1000, "system", probe)}, caller(strings.ToUpper(probeExe), strings.ToLower(ServiceSID("probe"))), samePath); why != "" {
		t.Fatalf("a path and SID in another case = %q", why)
	}
	// One of several enrolled services.
	if _, rec, why := matchService([]Enrollment{probeEnrollment(1000, "system", probe, other)}, caller(probeExe, ServiceSID("other")), samePath); why != "" || rec.Unit != "other.service" {
		t.Fatalf("the second service = %+v %q", rec, why)
	}

	refusals := map[string]struct {
		candidates []Enrollment
		caller     serviceCaller
		reason     string
	}{
		"a service that is not enrolled": {
			[]Enrollment{probeEnrollment(1000, "system", probe)}, caller(probeExe, ServiceSID("stranger")), "no service with this SID",
		},
		"a process with no service SID": {
			[]Enrollment{probeEnrollment(1000, "system", probe)}, caller(probeExe), "no service with this SID",
		},
		"every service, not one": {
			[]Enrollment{probeEnrollment(1000, "system", probe)}, caller(probeExe, "S"+"-1-5-80-0"), "no service with this SID",
		},
		"a record with no SID": {
			[]Enrollment{probeEnrollment(1000, "system", unitRecord{Unit: "probe.service", BinaryPath: probeExe})}, caller(probeExe, ""), "no service with this SID",
		},
		"a child of the service running another image": {
			[]Enrollment{probeEnrollment(1000, "system", probe)}, caller(`C:\Windows\System32\cmd.exe`, ServiceSID("probe")), "not the executable",
		},
		"a process whose image is unknown": {
			[]Enrollment{probeEnrollment(1000, "system", probe)}, caller("", ServiceSID("probe")), "not the executable",
		},
		"a user-scope enrollment": {
			[]Enrollment{probeEnrollment(1000, "user", probe)}, caller(probeExe, ServiceSID("probe")), "system scope",
		},
		"the service enrolled by two accounts": {
			[]Enrollment{probeEnrollment(1000, "system", probe), probeEnrollment(1001, "system", probe)}, caller(probeExe, ServiceSID("probe")), "more than one",
		},
	}
	for name, tc := range refusals {
		if _, _, why := matchService(tc.candidates, tc.caller, samePath); !strings.Contains(why, tc.reason) {
			t.Errorf("%s: reason %q, want one with %q", name, why, tc.reason)
		}
	}
}

func TestWindowsIdentifierAdmitsAServiceForRelease(t *testing.T) {
	svc := ServiceSID("probe")
	// A virtual account is its own SID, and runs in session 0.
	sys := &fakeWinSys{pid: 700, session: 0, proc: &fakeWinProc{sid: svc, start: "1337", exe: probeExe, ppid: 600}, tokSID: svc}
	id, err := winIdentifier(t, sys).Identify(nil)
	if err != nil {
		t.Fatal(err)
	}
	if id.UID != 0 || id.PID != 700 || id.SID != svc || id.Exe != probeExe || !id.ServiceOnly {
		t.Fatalf("identity = %+v", id)
	}
	id.Close()

	// A service that connects with another account's token is not served.
	sys = &fakeWinSys{pid: 700, session: 0, proc: &fakeWinProc{sid: svc, start: "1337", exe: probeExe, ppid: 600}, tokSID: "S-1-5-18"}
	if id, err := winIdentifier(t, sys).Identify(nil); !errors.Is(err, ErrTokenSession) || !sys.proc.closed {
		t.Fatalf("a service with another account's token = %+v, %v", id, err)
	}

	// A service whose process token this account may not read is described by
	// the system helper and served as that service; one the helper cannot
	// describe is not served at all, and neither is a process outside session
	// 0 whose token cannot be read.
	sys = &fakeWinSys{pid: 704, session: 0, proc: &fakeWinProc{sidErr: errTokenDenied, start: "1", created: 1},
		desc: &ProcessIdentity{SID: svc, Session: 0, PPID: 600, Created: 1, Exe: probeExe}, tokSID: svc}
	id, err = winIdentifier(t, sys).Identify(nil)
	if err != nil || !id.ServiceOnly || id.SID != svc || id.Exe != probeExe {
		t.Fatalf("an unreadable token in session 0 = %+v, %v", id, err)
	}
	id.Close()
	sys = &fakeWinSys{pid: 704, session: 0, proc: &fakeWinProc{sidErr: errTokenDenied, start: "1", created: 1}}
	if id, err := winIdentifier(t, sys).Identify(nil); !errors.Is(err, ErrNotDescribed) || !sys.proc.closed {
		t.Fatalf("an undescribed process in session 0 = %+v, %v", id, err)
	}
	sys = &fakeWinSys{pid: 705, session: 2, proc: &fakeWinProc{sidErr: errTokenDenied, start: "1"}}
	if id, err := winIdentifier(t, sys).Identify(nil); err == nil || !sys.proc.closed {
		t.Fatalf("an unreadable token in a user session = %+v, %v", id, err)
	}

	// Services run in session 0: a service SID elsewhere names no service.
	sys = &fakeWinSys{pid: 706, session: 1, proc: &fakeWinProc{sid: svc, start: "1", exe: probeExe}}
	if id, err := winIdentifier(t, sys).Identify(nil); !errors.Is(err, ErrNotUser) || !sys.proc.closed {
		t.Fatalf("a service SID in session 1 = %+v, %v", id, err)
	}

	// A service SID in the groups of another account counts as well.
	sys = &fakeWinSys{pid: 701, session: 0, proc: &fakeWinProc{sid: sidSystem, groups: []string{"S" + "-1-5-6", svc}, start: "1", exe: probeExe}, tokSID: sidSystem}
	id, err = winIdentifier(t, sys).Identify(nil)
	if err != nil || id.UID != 0 || !id.ServiceOnly {
		t.Fatalf("a service SID in the groups = %+v, %v", id, err)
	}
	id.Close()

	// A person's process in session 0 is still refused, and so is any process
	// whose only service SID is the group every service belongs to.
	for name, p := range map[string]*fakeWinProc{
		"a user in session 0":    {sid: sidAlice, start: "1"},
		"SYSTEM":                 {sid: sidSystem, start: "1"},
		"the group of all":       {sid: sidSystem, groups: []string{"S" + "-1-5-80-0"}, start: "1"},
		"a user holding no SIDs": {sid: sidBob, groups: []string{"S" + "-1-5-6"}, start: "1"},
	} {
		sys := &fakeWinSys{pid: 702, session: 0, proc: p}
		if id, err := winIdentifier(t, sys).Identify(nil); err == nil {
			id.Close()
			t.Errorf("%s was identified", name)
		} else if !errors.Is(err, ErrNotInteractive) && !errors.Is(err, ErrNotUser) {
			t.Errorf("%s: %v", name, err)
		} else if !p.closed {
			t.Errorf("%s: the process handle stayed open", name)
		}
	}

	// The service is pinned like a user: an exited process no longer matches.
	sys = &fakeWinSys{pid: 703, session: 0, proc: &fakeWinProc{sid: svc, start: "1", exe: probeExe}, tokSID: svc}
	id, err = winIdentifier(t, sys).Identify(nil)
	if err != nil {
		t.Fatal(err)
	}
	sys.proc.dead = true
	if err := id.Verify(); !errors.Is(err, ErrPeerGone) {
		t.Fatalf("an exited service = %v", err)
	}
	id.Close()
}
