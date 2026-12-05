package brokerd

import (
	"errors"
	"path/filepath"
	"strings"
	"testing"

	"github.com/keylatch/keylatch/internal/control"
)

// Account SIDs, spelled so no literal reads as a label.
const (
	sidAlice  = "S" + "-1-5-21-1-2-3-1001"
	sidBob    = "S" + "-1-5-21-1-2-3-1002"
	sidCarol  = "S" + "-1-5-21-1-2-3-1003"
	sidSystem = "S" + "-1-5-18"
)

func TestServiceSIDMatchesWindows(t *testing.T) {
	// The SID Windows documents for the TrustedInstaller service.
	if got, want := ServiceSID("TrustedInstaller"), "S"+"-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464"; got != want {
		t.Fatalf("ServiceSID = %s, want %s", got, want)
	}
	if ServiceSID("keylatch") != ServiceSID("KEYLATCH") {
		t.Fatal("service names are case-insensitive")
	}
	if ServiceSID("keylatch") == ServiceSID("keylatch2") {
		t.Fatal("different services share a SID")
	}
}

func TestSecurityDescriptors(t *testing.T) {
	svc := ServiceSID("keylatch")
	pipe := PipeSDDL(svc)
	if !strings.HasPrefix(pipe, "O:"+svc+"D:P") {
		t.Errorf("the pipe descriptor %q does not make the service its owner", pipe)
	}
	for _, want := range []string{"(D;;GA;;;NU)", "(A;;GA;;;SY)", "(A;;GA;;;" + svc + ")", "(A;;0x120183;;;IU)", "D:P"} {
		if !strings.Contains(pipe, want) {
			t.Errorf("pipe descriptor %q lacks %s", pipe, want)
		}
	}
	// Generic write would include FILE_CREATE_PIPE_INSTANCE.
	if strings.Contains(pipe, "GW") || strings.Contains(pipe, ";GRGW;") {
		t.Errorf("clients may create pipe instances: %s", pipe)
	}
	if mask := uint32(0x120183); mask&0x4 != 0 {
		t.Fatal("the client mask includes FILE_CREATE_PIPE_INSTANCE")
	}
	dir := DirSDDL(svc)
	if dir != "D:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;"+svc+")" || strings.Count(dir, "(A;") != 2 {
		t.Fatalf("directory descriptor = %s", dir)
	}
}

func TestIsUserSID(t *testing.T) {
	for sid, want := range map[string]bool{
		sidAlice:                  true,
		"S" + "-1-12-1-1-2-3-4":   true,
		sidSystem:                 false,
		"S" + "-1-5-19":           false,
		"S" + "-1-5-32-544":       false,
		"S" + "-1-5-80-1-2-3-4-5": false,
		"":                        false,
	} {
		if IsUserSID(sid) != want {
			t.Errorf("IsUserSID(%q) != %v", sid, want)
		}
	}
}

func TestAccountMap(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state", "accounts.json")
	m, err := OpenAccounts(path)
	if err != nil {
		t.Fatal(err)
	}
	a, err := m.UID(sidAlice)
	if err != nil || a != firstAccountID {
		t.Fatalf("first = %d, %v", a, err)
	}
	b, _ := m.UID(sidBob)
	if b != a+1 {
		t.Fatalf("second = %d", b)
	}
	if again, _ := m.UID(sidAlice); again != a {
		t.Fatalf("a known SID moved to %d", again)
	}
	if _, ok := m.Find("S" + "-1-5-21-9"); ok {
		t.Fatal("an unknown SID was found")
	}
	if sid, ok := m.SID(b); !ok || sid != sidBob {
		t.Fatalf("SID(%d) = %q", b, sid)
	}
	if _, ok := m.SID(7); ok {
		t.Fatal("an unassigned id resolved")
	}

	// A restart keeps the numbering.
	re, err := OpenAccounts(path)
	if err != nil {
		t.Fatal(err)
	}
	if got, ok := re.Find(sidBob); !ok || got != b {
		t.Fatalf("after restart = %d, %v", got, ok)
	}
	if c, _ := re.UID(sidCarol); c != b+1 {
		t.Fatalf("numbering continued at %d", c)
	}

	if _, err := OpenAccounts(t.TempDir()); err == nil {
		t.Fatal("a directory opened as the accounts file")
	}
}

func TestAccountMapBounds(t *testing.T) {
	dir := t.TempDir()
	m, _ := OpenAccounts(filepath.Join(dir, "a.json"))
	m.next = DefaultMaxUID + 1
	if _, err := m.UID("S" + "-1-5-21-5"); !errors.Is(err, ErrAccountsFull) {
		t.Fatalf("full = %v", err)
	}
	// A save failure leaves no half-assigned account behind.
	bad, _ := OpenAccounts(filepath.Join(dir, "file", "a.json"))
	if err := writeFileForTest(filepath.Join(dir, "file"), "x"); err != nil {
		t.Fatal(err)
	}
	if _, err := bad.UID("S" + "-1-5-21-6"); err == nil {
		t.Fatal("a failed save was ignored")
	}
	if _, ok := bad.Find("S" + "-1-5-21-6"); ok {
		t.Fatal("a failed save kept the account")
	}
	corrupt := filepath.Join(dir, "c.json")
	if err := writeFileForTest(corrupt, "{"); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenAccounts(corrupt); err == nil {
		t.Fatal("a corrupt accounts file opened")
	}
}

type fakeWinProc struct {
	sid, start, exe string
	groups          []string
	ppid            int
	created         uint64
	dead            bool
	sidErr          error
	startErr        error
	closed          bool
}

func (p *fakeWinProc) SID() (string, error)   { return p.sid, p.sidErr }
func (p *fakeWinProc) Start() (string, error) { return p.start, p.startErr }
func (p *fakeWinProc) Groups() []string       { return p.groups }
func (p *fakeWinProc) Exe() string            { return p.exe }
func (p *fakeWinProc) ParentPID() int         { return p.ppid }
func (p *fakeWinProc) Alive() bool            { return !p.dead }
func (p *fakeWinProc) Created() uint64        { return p.created }
func (p *fakeWinProc) Close()                 { p.closed = true }

type fakeWinSys struct {
	pid        int
	session    uint32
	cliErr     error
	proc       *fakeWinProc
	openErr    error
	tokSID     string
	tokGroup   []string
	tokSession uint32
	tokErr     error
	accepted   uint64
	desc       *ProcessIdentity
	descErr    error
	described  []describedKey
}

func (f *fakeWinSys) Token(control.Conn) (string, []string, uint32, error) {
	return f.tokSID, f.tokGroup, f.tokSession, f.tokErr
}

func (f *fakeWinSys) Describe(pid int, created uint64) (ProcessIdentity, error) {
	f.described = append(f.described, describedKey{pid, created})
	if f.descErr != nil {
		return ProcessIdentity{}, f.descErr
	}
	if f.desc == nil {
		return ProcessIdentity{}, errors.New("no system helper")
	}
	return *f.desc, nil
}

func (f *fakeWinSys) Client(control.Conn) (int, uint32, error) { return f.pid, f.session, f.cliErr }

// Accepted is a connection time after every fake process was created, unless
// a test sets one.
func (f *fakeWinSys) Accepted(control.Conn) uint64 {
	if f.accepted != 0 {
		return f.accepted
	}
	return ^uint64(0)
}
func (f *fakeWinSys) Open(int) (winProc, error) {
	if f.openErr != nil {
		return nil, f.openErr
	}
	return f.proc, nil
}

func winIdentifier(t *testing.T, sys *fakeWinSys) WindowsIdentifier {
	t.Helper()
	m, err := OpenAccounts(filepath.Join(t.TempDir(), "accounts.json"))
	if err != nil {
		t.Fatal(err)
	}
	return WindowsIdentifier{Sys: sys, Accounts: m}
}

func goodWin() *fakeWinSys {
	return &fakeWinSys{
		pid: 4242, session: 2,
		proc:   &fakeWinProc{sid: sidAlice, start: "133700000000000000", created: 133700000000000000, exe: `C:\Program Files\Keylatch\keylatch.exe`, ppid: 100},
		tokSID: sidAlice, tokSession: 2,
	}
}

// deniedWin is a client process the broker service may not open, which the
// system helper describes.
func deniedWin() *fakeWinSys {
	sys := goodWin()
	sys.proc.sid, sys.proc.sidErr, sys.proc.exe, sys.proc.ppid = "", errTokenDenied, "", 0
	sys.desc = &ProcessIdentity{SID: sidAlice, Session: 2, PPID: 100, Created: sys.proc.created, Exe: `C:\Program Files\Keylatch\keylatch.exe`}
	return sys
}

// The broker service may not open another account's process. The system
// helper describes it, named by pid and creation time, and its token's
// account is the identity; the token the client connected with only has to
// agree with it.
func TestWindowsIdentifierTakesTheAccountFromTheProcess(t *testing.T) {
	sys := deniedWin()
	id, err := winIdentifier(t, sys).Identify(nil)
	if err != nil {
		t.Fatal(err)
	}
	if id.SID != sidAlice || id.UID != firstAccountID || id.PID != 4242 || id.ParentPID != 100 || id.Exe == "" || id.Start == "" {
		t.Fatalf("identity = %+v", id)
	}
	if len(sys.described) != 1 || sys.described[0] != (describedKey{4242, 133700000000000000}) {
		t.Fatalf("described %v, want the client by pid and creation time", sys.described)
	}

	// A process the helper cannot describe has no proven account.
	sys = deniedWin()
	sys.descErr = errors.New("the helper did not start")
	if _, err := winIdentifier(t, sys).Identify(nil); !errors.Is(err, ErrNotDescribed) {
		t.Fatalf("an undescribed process = %v, want ErrNotDescribed", err)
	}
	// A process of another logon session than its connection.
	sys = deniedWin()
	sys.desc.Session = 3
	if _, err := winIdentifier(t, sys).Identify(nil); !errors.Is(err, ErrTokenSession) {
		t.Fatalf("a process of another session = %v, want ErrTokenSession", err)
	}
	// A process gone by the time it was described.
	sys = deniedWin()
	sys.proc.dead = true
	if _, err := winIdentifier(t, sys).Identify(nil); err == nil {
		t.Fatal("a client whose process is gone was identified")
	}
	// A process of an account that is not a user.
	sys = deniedWin()
	sys.desc.SID, sys.tokSID = sidSystem, sidSystem
	if _, err := winIdentifier(t, sys).Identify(nil); !errors.Is(err, ErrNotUser) {
		t.Fatalf("a system process = %v, want ErrNotUser", err)
	}
}

// A process that holds the client's pid but was created after the client
// connected is another process that took the pid: it is not identified, so a
// process of the job that connects and exits cannot hand its connection to
// one outside the job.
func TestWindowsIdentifierRefusesAProcessCreatedAfterTheConnection(t *testing.T) {
	for name, sys := range map[string]*fakeWinSys{"readable process": goodWin(), "described process": deniedWin()} {
		sys.accepted = sys.proc.created - 1
		if _, err := winIdentifier(t, sys).Identify(nil); !errors.Is(err, ErrPeerGone) || !sys.proc.closed {
			t.Errorf("%s created after the connection = %v, want ErrPeerGone", name, err)
		}
		if len(sys.described) != 0 {
			t.Errorf("%s: the helper was asked about a process that is not the client", name)
		}
	}
	sys := goodWin()
	sys.accepted = sys.proc.created + 1
	if _, err := winIdentifier(t, sys).Identify(nil); err != nil {
		t.Fatalf("a process created before it connected: %v", err)
	}
}

// The token a client connects with never names its account: a client that
// connects while impersonating another account, or a token of another logon
// session, is refused, whether or not the broker could open its process.
func TestWindowsIdentifierRefusesAConnectionTokenThatDisagrees(t *testing.T) {
	for name, sys := range map[string]*fakeWinSys{"readable process": goodWin(), "described process": deniedWin()} {
		other := *sys
		other.tokSID = sidBob
		if _, err := winIdentifier(t, &other).Identify(nil); !errors.Is(err, ErrTokenSession) {
			t.Errorf("%s, token of another account = %v, want ErrTokenSession", name, err)
		}
		session := *sys
		session.tokSession = sys.session + 1
		if _, err := winIdentifier(t, &session).Identify(nil); !errors.Is(err, ErrTokenSession) {
			t.Errorf("%s, token of another session = %v, want ErrTokenSession", name, err)
		}
		unread := *sys
		unread.tokErr = errors.New("the client sent nothing")
		if _, err := winIdentifier(t, &unread).Identify(nil); err == nil {
			t.Errorf("%s, unreadable token: identified", name)
		}
	}
}

func TestWindowsIdentifierBuildsAnIdentity(t *testing.T) {
	sys := goodWin()
	w := winIdentifier(t, sys)
	id, err := w.Identify(nil)
	if err != nil {
		t.Fatal(err)
	}
	if id.UID != firstAccountID || id.PID != 4242 || id.SID != sidAlice || id.Session != 2 || id.ParentPID != 100 || id.Exe == "" || id.Start == "" {
		t.Fatalf("identity = %+v", id)
	}
	if p := id.Peer(); p.SID != id.SID || p.Exe != id.Exe {
		t.Fatalf("peer = %+v", p)
	}
	// The same person gets the same partition on the next connection.
	again, err := w.Identify(nil)
	if err != nil || again.UID != id.UID {
		t.Fatalf("second connection = %+v, %v", again, err)
	}
	again.Close()
	if err := id.Verify(); err != nil {
		t.Fatalf("verify = %v", err)
	}
	sys.proc.start = "other"
	if err := id.Verify(); !errors.Is(err, ErrPeerGone) {
		t.Fatalf("a changed creation time = %v", err)
	}
	sys.proc.start = "133700000000000000"
	sys.proc.dead = true
	if err := id.Verify(); !errors.Is(err, ErrPeerGone) {
		t.Fatalf("an exited peer = %v", err)
	}
	id.Close()
	if !sys.proc.closed {
		t.Fatal("the process handle stayed open")
	}
}

func TestWindowsIdentifierRefusals(t *testing.T) {
	try := func(mutate func(*fakeWinSys)) (*fakeWinSys, error) {
		sys := goodWin()
		mutate(sys)
		id, err := winIdentifier(t, sys).Identify(nil)
		if err == nil {
			id.Close()
		}
		return sys, err
	}
	if _, err := try(func(s *fakeWinSys) { s.cliErr = errScript }); !errors.Is(err, errScript) {
		t.Fatalf("no client = %v", err)
	}
	if _, err := try(func(s *fakeWinSys) { s.pid = 0 }); !errors.Is(err, ErrNoPID) {
		t.Fatalf("pid 0 = %v", err)
	}
	if _, err := try(func(s *fakeWinSys) { s.session = 0 }); !errors.Is(err, ErrNotInteractive) {
		t.Fatalf("session 0 = %v", err)
	}
	if _, err := try(func(s *fakeWinSys) { s.openErr = errScript }); !errors.Is(err, ErrPeerGone) {
		t.Fatalf("a process that cannot be opened = %v", err)
	}
	if sys, err := try(func(s *fakeWinSys) { s.proc.sid = sidSystem }); !errors.Is(err, ErrNotUser) || !sys.proc.closed {
		t.Fatalf("SYSTEM = %v (closed %v)", err, sys.proc.closed)
	}
	if sys, err := try(func(s *fakeWinSys) { s.proc.sidErr = errScript }); !errors.Is(err, errScript) || !sys.proc.closed {
		t.Fatalf("an unreadable token = %v", err)
	}
	if sys, err := try(func(s *fakeWinSys) { s.proc.startErr = errScript }); !errors.Is(err, ErrPeerGone) || !sys.proc.closed {
		t.Fatalf("no creation time = %v", err)
	}
	sys := goodWin()
	w := winIdentifier(t, sys)
	w.Accounts.next = DefaultMaxUID + 1
	if _, err := w.Identify(nil); !errors.Is(err, ErrAccountsFull) || !sys.proc.closed {
		t.Fatalf("no partition ids = %v", err)
	}
}
