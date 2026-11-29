//go:build unix

package cli

import (
	"bytes"
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/keylatch/keylatch/internal/brokerapi"
	"github.com/keylatch/keylatch/internal/brokerd"
)

// macFake is a Mac's account directory and LaunchDaemons directory, and a log
// of what ran and what the broker was asked, in order.
type macFake struct {
	root     string
	accounts map[string]int
	events   []string
	// enrolled is what the broker lists: "connection unit".
	enrolled []string
	// failOn makes a command whose line contains it fail.
	failOn string
}

func (m *macFake) Run(_ context.Context, stdin []byte, name string, args ...string) ([]byte, error) {
	line := filepath.Base(name) + " " + strings.Join(args, " ")
	if filepath.Base(name) == "sudo" {
		line = "sudo " + line
	}
	if m.failOn != "" && strings.Contains(line, m.failOn) {
		m.events = append(m.events, "failed: "+line)
		return nil, errors.New("failed")
	}
	switch filepath.Base(name) {
	case "dscl":
		path := ""
		if len(args) > 2 {
			path = args[2]
		}
		acct := strings.TrimPrefix(strings.TrimPrefix(path, "/Users/"), "/Groups/")
		switch args[1] {
		case "-read":
			if _, ok := m.accounts[acct]; !ok {
				return nil, errors.New("no such key")
			}
			return []byte("UniqueID: 1\n"), nil
		case "-list":
			out := "_keylatch 300\n"
			for n, id := range m.accounts {
				out += n + " " + strconv.Itoa(id) + "\n"
			}
			return []byte(out), nil
		case "-create":
			if len(args) > 4 && args[3] == "UniqueID" {
				m.accounts[acct], _ = strconv.Atoi(args[4])
			}
			m.events = append(m.events, "dscl "+strings.Join(args[1:], " "))
		case "-delete":
			delete(m.accounts, acct)
			m.events = append(m.events, "dscl "+strings.Join(args[1:], " "))
		}
		return nil, nil
	case "tee":
		m.events = append(m.events, "write plist")
		return nil, os.WriteFile(args[0], stdin, 0o644)
	case "rm":
		m.events = append(m.events, "rm plist")
		if err := os.Remove(args[1]); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return nil, err
		}
		return nil, nil
	case "launchctl":
		m.events = append(m.events, "launchctl "+args[0])
	}
	return nil, nil
}

func (m *macFake) has(event string) bool {
	for _, e := range m.events {
		if strings.Contains(e, event) {
			return true
		}
	}
	return false
}

func (m *macFake) index(event string) int {
	for i, e := range m.events {
		if strings.Contains(e, event) {
			return i
		}
	}
	return -1
}

// macFixture runs the service commands as they run on a Mac: the hooks of
// service_cmd_darwin.go set, the host replaced by a fake.
func macFixture(t *testing.T) (*serviceFixture, *macFake) {
	t.Helper()
	f := newServiceFixture(t)
	m := &macFake{root: t.TempDir(), accounts: map[string]int{}}
	if err := os.MkdirAll(filepath.Join(m.root, "Library", "LaunchDaemons"), 0o755); err != nil {
		t.Fatal(err)
	}
	prevPrep, prevEnroll, prevRevoke, prevSvc, prevPin := platformPrepare, platformEnroll, platformRevoke, macServices, macPinOf
	platformPrepare, platformEnroll, platformRevoke = macPrepare, macEnrolled, macRevoke
	macServices = func() brokerd.MacServices { return brokerd.MacServices{Run: m, Root: m.root} }
	macPinOf = func(context.Context, []string) (string, error) {
		return `pinned to the code requirement cdhash H"ab12"`, nil
	}
	t.Cleanup(func() {
		platformPrepare, platformEnroll, platformRevoke, macServices, macPinOf = prevPrep, prevEnroll, prevRevoke, prevSvc, prevPin
	})
	f.broker.answer = func(req brokerapi.Request) brokerapi.Response {
		switch req.Op {
		case brokerapi.OpServiceEnroll:
			m.events = append(m.events, "broker enroll "+req.Service.Units[0])
			return brokerapi.Response{OK: true, Service: &brokerapi.ServiceResult{Capability: bytes.Repeat([]byte{1}, 32)}}
		case brokerapi.OpServiceRevoke:
			m.events = append(m.events, "broker revoke")
			var keep []string
			for _, e := range m.enrolled {
				conn, unit, _ := strings.Cut(e, " ")
				if conn != req.Service.Connection || (req.Service.Unit != "" && unit != req.Service.Unit) {
					keep = append(keep, e)
				}
			}
			m.enrolled = keep
			return brokerapi.Response{OK: true}
		case brokerapi.OpServiceList:
			var infos []brokerapi.ServiceInfo
			for _, e := range m.enrolled {
				conn, unit, _ := strings.Cut(e, " ")
				infos = append(infos, brokerapi.ServiceInfo{Connection: conn, Unit: unit, Scope: "system"})
			}
			return brokerapi.Response{OK: true, Service: &brokerapi.ServiceResult{Services: infos}}
		}
		return brokerapi.Response{}
	}
	return f, m
}

func (m *macFake) plist(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(m.root, "Library", "LaunchDaemons", "dev.keylatch.svc."+name+".plist"))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

var enrollWorker = []string{"enroll", "app-db", "--unit", "worker.service", "--", "/usr/local/libexec/worker", "--serve"}

func TestMacEnrollCreatesTheServiceThenTheBrokerThenLoadsIt(t *testing.T) {
	f, m := macFixture(t)
	if err := f.run(t, enrollWorker...); err != nil {
		t.Fatalf("enroll: %v\n%s", err, f.out)
	}
	created, asked, loaded := m.index("dscl -create /Users/_kl_svc_worker UniqueID"), m.index("broker enroll worker.service"), m.index("launchctl bootstrap")
	if created < 0 || asked < 0 || loaded < 0 || !(created < asked && asked < loaded) {
		t.Fatalf("order = %v", m.events)
	}
	if m.index("write plist") > asked {
		t.Fatalf("the property list was written after the broker was asked: %v", m.events)
	}
	body := m.plist(t, "worker")
	if !strings.Contains(body, "<string>_kl_svc_worker</string>") || !strings.Contains(body, "<string>/usr/local/libexec/worker</string>") || !strings.Contains(body, "<string>--serve</string>") {
		t.Fatalf("property list:\n%s", body)
	}
	out := f.out.String()
	for _, want := range []string{
		"enrolled worker.service for app-db",
		"worker.service runs as _kl_svc_worker: /usr/local/libexec/worker --serve",
		`pin: pinned to the code requirement cdhash H"ab12"`,
		"keylatch run app-db --runtime service",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
	// There is no credential file to seal.
	if len(f.sealed) != 0 {
		t.Fatal("a macOS service sealed a credential file")
	}
}

func TestMacEnrollRefusedLeavesNothingBehind(t *testing.T) {
	for name, setup := range map[string]func(f *serviceFixture){
		"no presence": func(f *serviceFixture) { f.broker.refuse = true },
		"the broker declined": func(f *serviceFixture) {
			inner := f.broker.answer
			f.broker.answer = func(req brokerapi.Request) brokerapi.Response {
				if req.Op == brokerapi.OpServiceEnroll {
					inner(req)
					return brokerapi.Response{Code: brokerapi.CodeRefused, Error: "the program is writable"}
				}
				return inner(req)
			}
		},
	} {
		f, m := macFixture(t)
		setup(f)
		err := f.run(t, enrollWorker...)
		if err == nil {
			t.Fatalf("%s: enrolled", name)
		}
		assertSecurityBlock(t, err)
		if len(m.accounts) != 0 || m.has("launchctl bootstrap") {
			t.Errorf("%s: accounts %v, events %v", name, m.accounts, m.events)
		}
		if _, err := os.Stat(filepath.Join(m.root, "Library", "LaunchDaemons", "dev.keylatch.svc.worker.plist")); err == nil {
			t.Errorf("%s: the property list remains", name)
		}
	}
}

func TestMacEnrollNeedsAProgramAndOneService(t *testing.T) {
	for name, args := range map[string][]string{
		"no program":      {"enroll", "app-db", "--unit", "worker.service"},
		"a relative path": {"enroll", "app-db", "--unit", "worker.service", "--", "worker"},
		"two units":       {"enroll", "app-db", "--unit", "a.service", "--unit", "b.service", "--", "/bin/true"},
		"a bad name":      {"enroll", "app-db", "--unit", "Worker.service", "--", "/bin/true"},
		"a systemd name":  {"enroll", "app-db", "--unit", "nginx.timer", "--", "/bin/true"},
		"two connections": {"enroll", "a", "b", "--unit", "w.service", "--", "/bin/true"},
	} {
		f, m := macFixture(t)
		err := f.run(t, args...)
		if err == nil {
			t.Errorf("%s: accepted", name)
		}
		if len(m.events) != 0 {
			t.Errorf("%s: touched the system: %v", name, m.events)
		}
	}
}

func TestMacEnrollWillNotTakeAnAccountThatIsNotYours(t *testing.T) {
	f, m := macFixture(t)
	m.accounts["_kl_svc_worker"] = 320
	err := f.run(t, enrollWorker...)
	var ce *CLIError
	if !errors.As(err, &ce) || !strings.Contains(err.Error(), "is not one of yours") {
		t.Fatalf("enroll over another's account = %v", err)
	}
	if m.has("write plist") || m.has("broker enroll") || m.accounts["_kl_svc_worker"] != 320 {
		t.Fatalf("the account was touched: %v %v", m.accounts, m.events)
	}
}

func TestMacEnrollAgainReplacesAndRestoresOnRefusal(t *testing.T) {
	f, m := macFixture(t)
	if err := f.run(t, enrollWorker...); err != nil {
		t.Fatal(err)
	}
	m.enrolled = []string{"app-db worker.service"}
	before := m.plist(t, "worker")
	m.events = nil
	f.out.Reset()

	f.broker.refuse = true
	err := f.run(t, "enroll", "app-db", "--unit", "worker.service", "--", "/usr/local/libexec/other")
	assertSecurityBlock(t, err)
	if got := m.plist(t, "worker"); got != before {
		t.Fatalf("a refused re-enrollment left the property list changed:\n%s", got)
	}
	if m.accounts["_kl_svc_worker"] == 0 || m.has("dscl -delete") {
		t.Fatalf("the account of a service that was enrolled was removed: %v %v", m.accounts, m.events)
	}
	if !m.has("launchctl bootstrap") {
		t.Fatalf("the service was not started again: %v", m.events)
	}

	f.broker.refuse = false
	m.events = nil
	if err := f.run(t, "enroll", "app-db", "--unit", "worker.service", "--", "/usr/local/libexec/other"); err != nil {
		t.Fatalf("re-enroll: %v", err)
	}
	if !strings.Contains(m.plist(t, "worker"), "/usr/local/libexec/other") || m.has("dscl -create /Users") {
		t.Fatalf("re-enroll: plist %s, events %v", m.plist(t, "worker"), m.events)
	}
}

func TestMacRevokeRemovesTheAccountAndTheLaunchDaemon(t *testing.T) {
	f, m := macFixture(t)
	if err := f.run(t, enrollWorker...); err != nil {
		t.Fatal(err)
	}
	m.enrolled = []string{"app-db worker.service"}
	m.events = nil
	f.out.Reset()
	if err := f.run(t, "revoke", "app-db"); err != nil {
		t.Fatalf("revoke: %v\n%s", err, f.out)
	}
	if !(m.index("broker revoke") < m.index("launchctl bootout") && m.index("launchctl bootout") < m.index("rm plist")) {
		t.Fatalf("order = %v", m.events)
	}
	if len(m.accounts) != 0 {
		t.Fatalf("accounts remain: %v", m.accounts)
	}
	if _, err := os.Stat(filepath.Join(m.root, "Library", "LaunchDaemons", "dev.keylatch.svc.worker.plist")); err == nil {
		t.Fatal("the property list remains")
	}
	if !strings.Contains(f.out.String(), "revoked worker.service for app-db; removed its LaunchDaemon and the account _kl_svc_worker") {
		t.Fatalf("output:\n%s", f.out)
	}
}

func TestMacRevokeKeepsAnAccountAnotherConnectionStillUses(t *testing.T) {
	f, m := macFixture(t)
	if err := f.run(t, enrollWorker...); err != nil {
		t.Fatal(err)
	}
	m.enrolled = []string{"app-db worker.service", "mail worker.service"}
	m.events = nil
	f.out.Reset()
	if err := f.run(t, "revoke", "app-db"); err != nil {
		t.Fatal(err)
	}
	if len(m.accounts) == 0 || m.has("dscl -delete") || m.has("rm plist") {
		t.Fatalf("a service still enrolled for mail lost its account: %v %v", m.accounts, m.events)
	}
	if !strings.Contains(f.out.String(), "account stays") {
		t.Fatalf("output:\n%s", f.out)
	}
}

func TestMacRevokeRefusedLeavesTheService(t *testing.T) {
	f, m := macFixture(t)
	if err := f.run(t, enrollWorker...); err != nil {
		t.Fatal(err)
	}
	m.enrolled = []string{"app-db worker.service"}
	f.broker.refuse = true
	assertSecurityBlock(t, f.run(t, "revoke", "app-db"))
	if len(m.accounts) == 0 {
		t.Fatal("a revoke that was not approved removed the account")
	}
}

func TestProgramAfterDashNeedsAMacOS(t *testing.T) {
	f := newServiceFixture(t)
	f.broker.answer = func(brokerapi.Request) brokerapi.Response {
		t.Fatal("the daemon was asked")
		return brokerapi.Response{}
	}
	err := f.run(t, enrollWorker...)
	var ce *CLIError
	if !errors.As(err, &ce) || !strings.Contains(err.Error(), "macOS") {
		t.Fatalf("a program after -- on a system that has none = %v", err)
	}
}

func TestSudoRunnerElevatesOnlyWhatChangesTheSystem(t *testing.T) {
	var got []string
	inner := runnerFunc(func(name string, args ...string) ([]byte, error) {
		got = append(got, name+" "+strings.Join(args, " "))
		return nil, nil
	})
	user := sudoRunner{inner: inner, euid: func() int { return 501 }}
	root := sudoRunner{inner: inner, euid: func() int { return 0 }}
	ctx := context.Background()
	for _, c := range []struct {
		r    sudoRunner
		name string
		args []string
		want string
	}{
		{user, "/usr/bin/dscl", []string{".", "-read", "/Users/x", "UniqueID"}, "/usr/bin/dscl . -read /Users/x UniqueID"},
		{user, "/usr/bin/dscl", []string{".", "-list", "/Users"}, "/usr/bin/dscl . -list /Users"},
		{user, "/usr/bin/dscl", []string{".", "-create", "/Users/x"}, "/usr/bin/sudo /usr/bin/dscl . -create /Users/x"},
		{user, "/usr/bin/dscl", []string{".", "-delete", "/Users/x"}, "/usr/bin/sudo /usr/bin/dscl . -delete /Users/x"},
		{user, "/usr/bin/tee", []string{"/Library/LaunchDaemons/x.plist"}, "/usr/bin/sudo /usr/bin/tee /Library/LaunchDaemons/x.plist"},
		{user, "/bin/launchctl", []string{"bootstrap", "system", "x"}, "/usr/bin/sudo /bin/launchctl bootstrap system x"},
		{root, "/usr/bin/dscl", []string{".", "-create", "/Users/x"}, "/usr/bin/dscl . -create /Users/x"},
		{root, "/usr/bin/tee", []string{"x"}, "/usr/bin/tee x"},
	} {
		got = nil
		if _, err := c.r.Run(ctx, nil, c.name, c.args...); err != nil || len(got) != 1 || got[0] != c.want {
			t.Errorf("%s %v = %v, %v; want %q", c.name, c.args, got, err, c.want)
		}
	}
}

type runnerFunc func(name string, args ...string) ([]byte, error)

func (f runnerFunc) Run(_ context.Context, _ []byte, name string, args ...string) ([]byte, error) {
	return f(name, args...)
}
