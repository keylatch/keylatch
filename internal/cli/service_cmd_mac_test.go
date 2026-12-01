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
	prevCheck := macCheckProgram
	platformPrepare, platformEnroll, platformRevoke = macPrepare, macEnrolled, macRevoke
	macServices = func() brokerd.MacServices { return brokerd.MacServices{Run: m, Root: m.root} }
	macPinOf = func(context.Context, []string) (string, error) {
		return `pinned to the code requirement cdhash H"ab12"`, nil
	}
	// The programs the tests name do not exist; on macOS the real check
	// would look for them on disk.
	macCheckProgram = nil
	t.Cleanup(func() {
		platformPrepare, platformEnroll, platformRevoke, macServices, macPinOf = prevPrep, prevEnroll, prevRevoke, prevSvc, prevPin
		macCheckProgram = prevCheck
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

var enrollWorker = []string{"add", "app-db", "--unit", "worker.service", "--", "/usr/local/libexec/worker", "--serve"}

func TestMacEnrollNeedsAProgramAndOneService(t *testing.T) {
	for name, c := range map[string]struct {
		args []string
		want string
	}{
		"no program":      {[]string{"add", "app-db", "--unit", "worker.service"}, "name the program the service runs after --"},
		"a relative path": {[]string{"add", "app-db", "--unit", "worker.service", "--", "worker"}, "name the program the service runs after --"},
		"two units":       {[]string{"add", "app-db", "--unit", "a.service", "--unit", "b.service", "--", "/bin/true"}, "is one --unit <name>.service"},
		"a bad name":      {[]string{"add", "app-db", "--unit", "Worker.service", "--", "/bin/true"}, "service enroll:"},
		"a systemd name":  {[]string{"add", "app-db", "--unit", "nginx.timer", "--", "/bin/true"}, "service enroll:"},
		"two connections": {[]string{"add", "a", "b", "--unit", "w.service", "--", "/bin/true"}, "accepts 1 arg(s), received 2"},
	} {
		f, m := macFixture(t)
		err := f.run(t, c.args...)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: err = %v, want it to contain %q", name, err, c.want)
		}
		if len(m.events) != 0 {
			t.Errorf("%s: touched the system: %v", name, m.events)
		}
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
