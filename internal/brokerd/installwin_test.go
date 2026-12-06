package brokerd

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/keylatch/keylatch/internal/brokerd/keys"
)

type fakeWinHost struct {
	elevated bool
	missing  map[string]bool
	dirs     map[string]string
	exists   bool
	created  []ServiceSpec
	started  int
	store    *fakeStore
	sids     map[string]string
	failDir  error
	failSvc  error
	failRun  error
	access   map[string]string
	// givenToAdmins and eventSources record what the install gave to the
	// Administrators and which event sources it registered.
	givenToAdmins []string
	eventSources  []string
}

func (h *fakeWinHost) SetServiceAccess(name, sddl string) error {
	if h.access == nil {
		h.access = map[string]string{}
	}
	h.access[name] = sddl
	return nil
}

func (h *fakeWinHost) Elevated() bool { return h.elevated }

func (h *fakeWinHost) GiveToAdministrators(p string) error {
	h.givenToAdmins = append(h.givenToAdmins, p)
	return nil
}

func (h *fakeWinHost) RegisterEventSource(name string) error {
	h.eventSources = append(h.eventSources, name)
	return nil
}

func (h *fakeWinHost) RemoveEventSource(string) (bool, error) { return false, nil }

// By default the fake host runs from the system copy, so an install copies nothing.
const fakeProgramDir = `C:\Program Files\Keylatch`

func (h *fakeWinHost) Executable() (string, error) {
	return filepath.Join(fakeProgramDir, "keylatch.exe"), nil
}
func (h *fakeWinHost) ProgramDir() (string, error)         { return fakeProgramDir, nil }
func (h *fakeWinHost) SecureProgramFile(*os.File) error    { return nil }
func (h *fakeWinHost) SecureProgramDir(string) error       { return nil }
func (h *fakeWinHost) ServiceImage(string) (string, error) { return "", nil }
func (h *fakeWinHost) SetServiceImage(string, string, []string) error {
	return nil
}
func (h *fakeWinHost) CheckTrusted(string) error { return nil }
func (h *fakeWinHost) StopService(string) error  { return nil }
func (h *fakeWinHost) Binary(name string) (string, error) {
	if h.missing[name] {
		return "", errScript
	}
	return `C:\Program Files\Keylatch\` + name, nil
}

func (h *fakeWinHost) SecureDir(path, sddl string) error {
	if h.failDir != nil {
		return h.failDir
	}
	if h.dirs == nil {
		h.dirs = map[string]string{}
	}
	h.dirs[path] = sddl
	return nil
}
func (h *fakeWinHost) ServiceExists(string) (bool, error) { return h.exists, nil }
func (h *fakeWinHost) CreateService(s ServiceSpec) error {
	h.created = append(h.created, s)
	return h.failSvc
}
func (h *fakeWinHost) StartService(string) error       { h.started++; return nil }
func (h *fakeWinHost) RootStore(string) keys.RootStore { return h.store }
func (h *fakeWinHost) ResolveSID(a string) (string, error) {
	if sid, ok := h.sids[a]; ok {
		return sid, nil
	}
	return "", errScript
}

func TestWindowsInstallFreshHost(t *testing.T) {
	host := &fakeWinHost{elevated: true, store: &fakeStore{}}
	run := &scriptRunner{}
	in := &WindowsInstaller{Host: host, Run: run, StateRoot: `C:\ProgramData\keylatch`}
	res, err := in.Install(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	svcSID := ServiceSID("keylatch")
	if got := host.dirs[`C:\ProgramData\keylatch`]; got != DirSDDL(svcSID) {
		t.Fatalf("state descriptor = %q", got)
	}
	var presence string
	for dir, sddl := range host.dirs {
		if sddl == AdminDirSDDL(svcSID) {
			presence = dir
		}
	}
	if presence == "" || !strings.HasSuffix(presence, WindowsAdminDirName) {
		t.Fatalf("presence directory = %q in %v", presence, host.dirs)
	}
	if len(host.created) != 3 || host.created[0].Account != `NT SERVICE\keylatch` || host.created[0].Exe != `C:\Program Files\Keylatch\keylatchd.exe` {
		t.Fatalf("services = %+v", host.created)
	}
	if got := strings.Join(host.created[0].Args, " "); !strings.Contains(got, "broker --service --state") {
		t.Fatalf("service arguments = %s", got)
	}
	// The helpers are on-demand LocalSystem services that only the keylatch
	// broker service may start: the secure prompt and the sandbox.
	for i, want := range []struct{ name, arg string }{{WindowsPromptServiceName, PromptServiceArg}, {WindowsSandboxServiceName, SandboxServiceArg}} {
		helper := host.created[1+i]
		if helper.Name != want.name || helper.Account != "LocalSystem" || !helper.OnDemand || strings.Join(helper.Args, " ") != want.arg {
			t.Fatalf("helper service = %+v, want %s", helper, want.name)
		}
		if got := host.access[want.name]; got != HelperServiceSDDL(svcSID) || !strings.Contains(got, svcSID) {
			t.Fatalf("%s service access = %q", want.name, got)
		}
	}
	if host.created[0].OnDemand {
		t.Fatal("the broker service is on demand")
	}
	if host.started != 1 || !res.RootCreated {
		t.Fatalf("started %d, result %+v", host.started, res)
	}
	if len(run.calls) != 0 {
		t.Fatalf("the installer ran commands (no presence helper is registered at logon): %v", run.calls)
	}
	if want := filepath.Join(presence, WindowsRootFile); len(host.givenToAdmins) != 1 || host.givenToAdmins[0] != want {
		t.Fatalf("given to the Administrators = %v, want %s", host.givenToAdmins, want)
	}
	if got := strings.Join(host.eventSources, " "); got != "keylatch "+WindowsPromptServiceName+" "+WindowsSandboxServiceName {
		t.Fatalf("event sources = %s", got)
	}
}

func TestWindowsInstallRepeatsAndRefuses(t *testing.T) {
	host := &fakeWinHost{elevated: true, exists: true, store: &fakeStore{exists: true}}
	run := &scriptRunner{}
	res, err := (&WindowsInstaller{Host: host, Run: run}).Install(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(host.created) != 0 || res.RootCreated || run.called("reg") {
		t.Fatalf("a repeat run changed the machine: %+v %v", res, run.calls)
	}
	if host.started != 1 {
		t.Fatal("the service was not started")
	}
	// A repeat run gives a root an earlier install left to an administrator's own
	// account to the Administrators, so the service starts with it.
	if len(host.givenToAdmins) != 1 || filepath.Base(host.givenToAdmins[0]) != WindowsRootFile {
		t.Fatalf("given to the Administrators on a repeat = %v", host.givenToAdmins)
	}

	host = &fakeWinHost{elevated: false, store: &fakeStore{}}
	if _, err := (&WindowsInstaller{Host: host, Run: run}).Install(context.Background()); !errors.Is(err, ErrNotAdmin) {
		t.Fatalf("not elevated = %v", err)
	}
	host = &fakeWinHost{elevated: true, store: &fakeStore{}, missing: map[string]bool{"keylatchd.exe": true}}
	if _, err := (&WindowsInstaller{Host: host, Run: run}).Install(context.Background()); err == nil {
		t.Fatal("a missing daemon binary was accepted")
	}
	host = &fakeWinHost{elevated: true, store: &fakeStore{}, failDir: errScript}
	if _, err := (&WindowsInstaller{Host: host, Run: run}).Install(context.Background()); !errors.Is(err, errScript) {
		t.Fatalf("a directory failure = %v", err)
	}
	host = &fakeWinHost{elevated: true, store: &fakeStore{err: errScript}}
	if _, err := (&WindowsInstaller{Host: host, Run: run}).Install(context.Background()); !errors.Is(err, errScript) {
		t.Fatalf("a root store failure = %v", err)
	}
	host = &fakeWinHost{elevated: true, store: &fakeStore{}, failSvc: errScript}
	if _, err := (&WindowsInstaller{Host: host, Run: run}).Install(context.Background()); !errors.Is(err, errScript) {
		t.Fatalf("a service failure = %v", err)
	}
}

func TestEnrollWindows(t *testing.T) {
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	pem := pemOf(t, &k.PublicKey)
	dir := t.TempDir()
	host := &fakeWinHost{elevated: true, sids: map[string]string{`PC\alice`: sidAlice, `NT AUTHORITY\SYSTEM`: sidSystem}}
	// Hello signs with RSA and the broker verifies RSA only, so another kind of
	// key is refused at enrolment instead of enrolling and never matching.
	ec, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if _, err := EnrollWindows(host, dir, `PC\alice`, pemOf(t, &ec.PublicKey)); err == nil || !strings.Contains(err.Error(), "RSA") {
		t.Fatalf("an ECDSA key enrolled: %v", err)
	}
	if _, serr := os.Stat(filepath.Join(dir, "presence", sidAlice+".pem")); serr == nil {
		t.Fatal("a refused key was written")
	}
	path, err := EnrollWindows(host, dir, `PC\alice`, pem)
	if err != nil || path != filepath.Join(dir, "presence", sidAlice+".pem") {
		t.Fatalf("enroll = %q, %v", path, err)
	}
	if got := strings.Join(host.givenToAdmins, "|"); got != filepath.Join(dir, "presence")+"|"+path {
		t.Fatalf("given to the Administrators = %s", got)
	}
	// The service finds the key through the account map.
	m, _ := OpenAccounts(filepath.Join(t.TempDir(), "a.json"))
	uid, _ := m.UID(sidAlice)
	keyDir := filepath.Join(dir, "presence")
	if _, err := (DirKeys{Dir: keyDir, NameOf: m.SID}).PresenceKey(uid); err != nil {
		t.Fatalf("the service cannot load the enrolled key: %v", err)
	}
	if _, err := (DirKeys{Dir: keyDir, NameOf: m.SID}).PresenceKey(uid + 1); !errors.Is(err, ErrNoPresenceKey) {
		t.Fatalf("an unmapped user = %v", err)
	}
	if _, err := EnrollWindows(host, dir, `NT AUTHORITY\SYSTEM`, pem); !errors.Is(err, ErrNotUser) {
		t.Fatalf("SYSTEM = %v", err)
	}
	if _, err := EnrollWindows(host, dir, `PC\nobody`, pem); err == nil {
		t.Fatal("an unknown account enrolled")
	}
	if _, err := EnrollWindows(host, dir, `PC\alice`, []byte("junk")); err == nil {
		t.Fatal("junk enrolled")
	}
	host.elevated = false
	if _, err := EnrollWindows(host, dir, `PC\alice`, pem); !errors.Is(err, ErrNotAdmin) {
		t.Fatalf("not elevated = %v", err)
	}
	if err := (DirKeys{Dir: dir}).EnrollNamed(`..\evil`, pem); err == nil {
		t.Fatal("a key name escaped the directory")
	}
}

// The helper's pipe name ends in a random part the service picks for each
// start of the helper; the helper takes nothing else as its pipe.
func TestHelperPipeNamesAreRandomAndChecked(t *testing.T) {
	a, err := newHelperPipeToken()
	if err != nil {
		t.Fatal(err)
	}
	b, err := newHelperPipeToken()
	if err != nil || a == b {
		t.Fatalf("two pipe names %q and %q, %v", a, b, err)
	}
	for _, h := range []helperService{promptHelper, sandboxHelper} {
		name, err := h.pipeFrom(a)
		if err != nil || name != h.PipePrefix+a {
			t.Fatalf("pipe name %q, %v", name, err)
		}
		for _, bad := range []string{"", "short", strings.Repeat("g", 32), strings.Repeat("A", 32), `..\\x`} {
			if _, err := h.pipeFrom(bad); err == nil {
				t.Errorf("%q was taken as a pipe name", bad)
			}
		}
	}
	if promptHelper.PipePrefix == sandboxHelper.PipePrefix {
		t.Fatal("the helpers share a pipe name")
	}
}

// A helper's pipe and service name the system and the keylatch broker service
// and nobody else: no user, no network logon, no administrator on the pipe.
func TestHelperAccessNamesOnlyTheSystemAndTheService(t *testing.T) {
	svc := ServiceSID(WindowsServiceName)
	pipe := HelperPipeSDDL(svc)
	if !strings.HasPrefix(pipe, "O:SYD:P") || strings.Count(pipe, "(A;") != 2 || !strings.Contains(pipe, "(A;;GA;;;SY)") || !strings.Contains(pipe, ";;;"+svc+")") {
		t.Fatalf("pipe access = %q", pipe)
	}
	for _, other := range []string{"WD", "IU", "SU", "BA", "AU", "BU"} {
		if strings.Contains(pipe, ";;;"+other+")") {
			t.Errorf("the pipe names %s: %q", other, pipe)
		}
	}
	if strings.Contains(pipe, "GA;;;"+svc) {
		t.Errorf("the service has more than read and write on the pipe: %q", pipe)
	}
}
