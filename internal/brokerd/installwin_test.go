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
	files    map[string][]byte
}

func (h *fakeWinHost) ReadFile(path string) ([]byte, error) {
	b, ok := h.files[path]
	if !ok {
		return nil, os.ErrNotExist
	}
	return b, nil
}

func (h *fakeWinHost) WriteFile(path string, data []byte) error {
	if h.files == nil {
		h.files = map[string][]byte{}
	}
	h.files[path] = data
	return nil
}

func (h *fakeWinHost) SetServiceAccess(name, sddl string) error {
	if h.access == nil {
		h.access = map[string]string{}
	}
	h.access[name] = sddl
	return nil
}

func (h *fakeWinHost) Elevated() bool { return h.elevated }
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
	if len(host.created) != 2 || host.created[0].Account != `NT SERVICE\keylatch` || host.created[0].Exe != `C:\Program Files\Keylatch\keylatchd.exe` {
		t.Fatalf("services = %+v", host.created)
	}
	if got := strings.Join(host.created[0].Args, " "); !strings.Contains(got, "broker --service --state") {
		t.Fatalf("service arguments = %s", got)
	}
	// The secure-prompt helper is an on-demand LocalSystem service that only the
	// keylatch broker service may start.
	helper := host.created[1]
	if helper.Name != WindowsPromptServiceName || helper.Account != "LocalSystem" || !helper.OnDemand || strings.Join(helper.Args, " ") != PromptServiceArg {
		t.Fatalf("prompt service = %+v", helper)
	}
	if got := host.access[WindowsPromptServiceName]; got != PromptServiceSDDL(svcSID) || !strings.Contains(got, svcSID) {
		t.Fatalf("prompt service access = %q", got)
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

// The installer records a random part of the helper's pipe name in the
// administrator directory, once; a later install keeps it.
func TestWindowsInstallRecordsTheHelpersPipeName(t *testing.T) {
	h := &fakeWinHost{elevated: true}
	admin := t.TempDir()
	if created, err := ensurePromptPipeName(h, admin); err != nil || !created {
		t.Fatalf("first install: %v, %v", created, err)
	}
	first := string(h.files[filepath.Join(admin, PromptPipeFile)])
	name, err := promptPipeFrom([]byte(first))
	if err != nil || !strings.HasPrefix(name, promptPipePrefix) || len(name) != len(promptPipePrefix)+32 {
		t.Fatalf("pipe name %q, %v", name, err)
	}
	if created, err := ensurePromptPipeName(h, admin); err != nil || created || string(h.files[filepath.Join(admin, PromptPipeFile)]) != first {
		t.Fatalf("a second install replaced the name: %v, %v", created, err)
	}
	for _, bad := range []string{"", "short", strings.Repeat("g", 32), `..\\x`} {
		if _, err := promptPipeFrom([]byte(bad)); err == nil {
			t.Errorf("%q was accepted as a pipe name", bad)
		}
	}
}
