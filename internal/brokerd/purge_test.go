package brokerd

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// sim is a host that answers the programs a purge runs from a set of things
// that exist, and forgets each thing the program that removes it is run on.
type sim struct {
	mu     sync.Mutex
	things map[string]bool
	fail   map[string]error
	calls  []string
	// output answers a command line that starts with the key, before anything else.
	output map[string]string
	// onRun runs a side effect for a command line.
	onRun func(line string)
	// attrs overrides the answer of `dscl . -read <record> <key>`, by "<record> <key>".
	attrs map[string]string
	// passwd is the line `getent passwd keylatch` prints.
	passwd string
}

func newSim(things ...string) *sim {
	s := &sim{things: map[string]bool{}, fail: map[string]error{}, output: map[string]string{}, attrs: map[string]string{},
		passwd: "keylatch:x:999:988:Keylatch broker:/var/lib/keylatch:/usr/sbin/nologin"}
	for _, t := range things {
		s.things[t] = true
	}
	return s
}

func (s *sim) has(t string) bool { s.mu.Lock(); defer s.mu.Unlock(); return s.things[t] }
func (s *sim) drop(t string)     { s.mu.Lock(); defer s.mu.Unlock(); delete(s.things, t) }

var errAbsent = errors.New("exit status 1")

func (s *sim) Run(_ context.Context, _ []byte, name string, args ...string) ([]byte, error) {
	line := strings.Join(append([]string{filepath.Base(name)}, args...), " ")
	s.mu.Lock()
	s.calls = append(s.calls, line)
	s.mu.Unlock()
	for prefix, err := range s.fail {
		if strings.HasPrefix(line, prefix) {
			return nil, err
		}
	}
	if s.onRun != nil {
		s.onRun(line)
	}
	s.mu.Lock()
	for prefix, out := range s.output {
		if strings.HasPrefix(line, prefix) {
			s.mu.Unlock()
			return []byte(out), nil
		}
	}
	s.mu.Unlock()
	return s.answer(line)
}

func (s *sim) answer(line string) ([]byte, error) {
	f := strings.Fields(line)
	switch {
	case strings.HasPrefix(line, "systemctl is-active "):
		if s.has("active:" + f[2]) {
			return []byte("active\n"), nil
		}
		return []byte("inactive\n"), errAbsent
	case strings.HasPrefix(line, "systemctl disable --now "):
		s.drop("active:" + f[3])
	case strings.HasPrefix(line, "getent "):
		if !s.has(f[1] + ":" + f[2]) {
			return nil, errAbsent
		}
		if f[1] == "passwd" {
			return []byte(s.passwd + "\n"), nil
		}
		return []byte("keylatch:x:988:\n"), nil
	case strings.HasPrefix(line, "dpkg -S ") || strings.HasPrefix(line, "rpm -qf "):
		if !s.has("owned:" + f[len(f)-1]) {
			return nil, errAbsent
		}
	case line == "userdel keylatch":
		s.drop("passwd:keylatch")
		s.drop("group:keylatch")
	case line == "groupdel keylatch":
		s.drop("group:keylatch")
	case strings.HasPrefix(line, "launchctl print "):
		if !s.has("job:" + f[2]) {
			return nil, errAbsent
		}
	case strings.HasPrefix(line, "launchctl bootout "):
		s.drop("job:" + f[2])
	case strings.HasPrefix(line, "security authorizationdb read"):
		if !s.has("right") {
			return nil, errAbsent
		}
	case strings.HasPrefix(line, "security authorizationdb remove"):
		s.drop("right")
	case strings.HasPrefix(line, "security find-generic-password"):
		if !s.has("keychain") {
			return nil, errAbsent
		}
	case strings.HasPrefix(line, "security delete-generic-password"):
		s.drop("keychain")
	case strings.HasPrefix(line, "dscl . -read "):
		if !s.has("dscl:" + f[3]) {
			return nil, errAbsent
		}
		if len(f) > 4 {
			return s.attribute(f[3], f[4]), nil
		}
	case strings.HasPrefix(line, "dscl . -delete "):
		s.drop("dscl:" + f[3])
	case strings.HasPrefix(line, "dscl . -list /Users"):
		return []byte("root\n_keylatch\n"), nil
	case strings.HasPrefix(line, "sc.exe delete "):
		s.drop("svc:" + f[2])
	case strings.HasPrefix(line, "reg.exe delete "):
		s.drop("reg:" + strings.TrimSuffix(strings.TrimPrefix(line, "reg.exe delete "), " /f"))
	}
	return nil, nil
}

// attribute answers `dscl . -read record key`: the ids of the service range and
// the descriptions the install gives, unless the test says otherwise.
func (s *sim) attribute(record, key string) []byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	if v, ok := s.attrs[record+" "+key]; ok {
		return []byte(v)
	}
	switch key {
	case "RealName":
		return []byte("RealName:\n Keylatch broker\n")
	default:
		return []byte(key + ": 300\n")
	}
}

func mkfile(t *testing.T, root, rel string) {
	t.Helper()
	full := filepath.Join(root, rel)
	require.NoError(t, os.MkdirAll(filepath.Dir(full), 0o755))
	require.NoError(t, os.WriteFile(full, []byte("x"), 0o600))
}

func makeDirs(t *testing.T, root string, rels ...string) {
	t.Helper()
	for _, r := range rels {
		require.NoError(t, os.MkdirAll(filepath.Join(root, r), 0o755))
	}
}

func kinds(l []Leftover) []string {
	var out []string
	for _, x := range l {
		out = append(out, x.Kind)
	}
	return out
}

func statusOf(res PurgeResult, kind, name string) string {
	for _, it := range res.Items {
		if it.Kind == kind && it.Name == name {
			return it.Status
		}
	}
	return ""
}

func indexOf(calls []string, line string) int {
	for i, c := range calls {
		if c == line {
			return i
		}
	}
	return len(calls)
}

func linuxHost(t *testing.T) (*Installer, *sim, string) {
	t.Helper()
	root := t.TempDir()
	s := newSim("passwd:keylatch", "group:keylatch")
	for _, u := range linuxUnits {
		mkfile(t, root, "etc/systemd/system/"+u.name)
		s.things["active:"+u.name] = true
	}
	mkfile(t, root, "etc/systemd/system/sockets.target.wants/keylatchd.socket")
	mkfile(t, root, "etc/systemd/system/sockets.target.wants/keylatch-sandbox.socket")
	mkfile(t, root, polkitDest)
	mkfile(t, root, sysusersDest)
	mkfile(t, root, "etc/keylatch/root.cred")
	mkfile(t, root, "var/lib/keylatch/users/1000/store")
	makeDirs(t, root, "run/keylatch", "run/keylatch-sandbox")
	var out bytes.Buffer
	return &Installer{Root: root, Run: s, Euid: func() int { return 0 }, Out: &out}, s, root
}

func TestLinuxLeftoversNamesEveryKind(t *testing.T) {
	in, _, _ := linuxHost(t)
	left, err := in.Leftovers(context.Background())
	require.NoError(t, err)
	got := kinds(left)
	for _, want := range []string{"service", "sandbox helper", "polkit policy", "sysusers entry", "state", "socket directory", "account", "group"} {
		assert.Contains(t, got, want)
	}
	var names []string
	for _, l := range left {
		names = append(names, l.Name)
	}
	assert.Contains(t, names, "/run/keylatch-sandbox")
	assert.Contains(t, names, "/etc/systemd/system/sockets.target.wants/keylatchd.socket")
	assert.Contains(t, names, "keylatch-sandbox.service (active)")
}

func TestLinuxPurgeRemovesEverythingAndRunsAgain(t *testing.T) {
	in, s, root := linuxHost(t)
	res, err := in.Purge(context.Background())
	require.NoError(t, err)
	assert.Empty(t, res.Leftovers)
	assert.Equal(t, PurgeRemoved, statusOf(res, "sandbox helper", "keylatch-sandbox.socket"))
	assert.Equal(t, PurgeRemoved, statusOf(res, "account", "keylatch"))
	assert.Equal(t, PurgeRemoved, statusOf(res, "state", "/var/lib/keylatch"))
	assert.Equal(t, PurgeRemoved, statusOf(res, "socket directory", "/run/keylatch"))
	assert.NoDirExists(t, filepath.Join(root, "etc/keylatch"))
	assert.Less(t, indexOf(s.calls, "systemctl disable --now keylatchd.socket"), indexOf(s.calls, "systemctl disable --now keylatchd.service"), "the socket stops first")

	again, err := in.Purge(context.Background())
	require.NoError(t, err)
	for _, it := range again.Items {
		assert.Equal(t, PurgeMissing, it.Status, "%s %s", it.Kind, it.Name)
	}
}

func TestLinuxPurgeLeavesPackagedUnitFilesToThePackage(t *testing.T) {
	in, _, root := linuxHost(t)
	require.NoError(t, os.Remove(filepath.Join(root, "etc/systemd/system/keylatchd.service")))
	mkfile(t, root, "usr/lib/systemd/system/keylatchd.service")
	res, err := in.Purge(context.Background())
	require.NoError(t, err)
	assert.Equal(t, PurgeKept, statusOf(res, "service", "keylatchd.service"))
	assert.FileExists(t, filepath.Join(root, "usr/lib/systemd/system/keylatchd.service"))
}

func TestLinuxPurgeFailureIsFinishedByTheNextRun(t *testing.T) {
	in, s, _ := linuxHost(t)
	s.fail["userdel"] = errors.New("userdel: user keylatch is currently used by process 42")
	res, err := in.Purge(context.Background())
	require.Error(t, err)
	assert.ErrorIs(t, err, ErrLeftovers)
	assert.Contains(t, err.Error(), "currently used by process")
	assert.Equal(t, PurgeFailed, statusOf(res, "account", "keylatch"))
	assert.Equal(t, []string{"account"}, kinds(res.Leftovers))

	delete(s.fail, "userdel")
	res, err = in.Purge(context.Background())
	require.NoError(t, err)
	assert.Empty(t, res.Leftovers)
	assert.Equal(t, PurgeRemoved, statusOf(res, "account", "keylatch"))
	assert.Equal(t, PurgeMissing, statusOf(res, "state", "/var/lib/keylatch"))
}

func TestPurgeNeedsPrivilege(t *testing.T) {
	in, _, _ := linuxHost(t)
	in.Euid = func() int { return 1000 }
	_, err := in.Purge(context.Background())
	assert.ErrorIs(t, err, ErrPurgeNotPrivileged)
	mac := &MacInstaller{Root: t.TempDir(), Run: newSim(), Euid: func() int { return 501 }}
	_, err = mac.Purge(context.Background())
	assert.ErrorIs(t, err, ErrPurgeNotPrivileged)
	win := &WindowsInstaller{Host: &winSim{sim: newSim()}, Run: newSim()}
	_, err = win.Purge(context.Background())
	assert.ErrorIs(t, err, ErrPurgeNotPrivileged)
}

func macHost(t *testing.T) (*MacInstaller, *sim, string) {
	t.Helper()
	root := t.TempDir()
	s := newSim("right", "keychain", "dscl:/Users/_keylatch", "dscl:/Groups/_keylatch")
	for _, j := range macJobs {
		mkfile(t, root, j.plist)
		s.things["job:system/"+j.label] = true
	}
	for _, sock := range macSockets {
		mkfile(t, root, sock)
	}
	mkfile(t, root, macStateDir+"/keys/root.key")
	var out bytes.Buffer
	return &MacInstaller{Root: root, Run: s, Euid: func() int { return 0 }, Out: &out}, s, root
}

func TestMacLeftoversNamesEveryKind(t *testing.T) {
	in, _, _ := macHost(t)
	left, err := in.Leftovers(context.Background())
	require.NoError(t, err)
	got := kinds(left)
	for _, want := range []string{"service", "presence helper", "sandbox helper", "property list", "socket", "account", "group", "state", "presence right", "keychain item"} {
		assert.Contains(t, got, want)
	}
}

func TestMacPurgeRemovesEverythingAndRunsAgain(t *testing.T) {
	in, s, root := macHost(t)
	res, err := in.Purge(context.Background())
	require.NoError(t, err)
	assert.Empty(t, res.Leftovers)
	assert.Equal(t, PurgeRemoved, statusOf(res, "sandbox helper", MacSandboxLabel))
	assert.Equal(t, PurgeRemoved, statusOf(res, "presence helper", MacAuthzLabel))
	assert.Equal(t, PurgeRemoved, statusOf(res, "account", MacAccount))
	assert.NoDirExists(t, filepath.Join(root, macStateDir))
	assert.NoFileExists(t, filepath.Join(root, macSandboxPlist))
	assert.Less(t, indexOf(s.calls, "launchctl bootout system/"+MacSandboxLabel), indexOf(s.calls, "security authorizationdb remove "+MacPresenceRight))

	again, err := in.Purge(context.Background())
	require.NoError(t, err)
	for _, it := range again.Items {
		assert.Equal(t, PurgeMissing, it.Status, "%s %s", it.Kind, it.Name)
	}
}

func TestMacPurgeKeepsFilesWhileAJobIsStillLoaded(t *testing.T) {
	prevLimit, prevPoll := unloadLimit, unloadPoll
	unloadLimit, unloadPoll = 20*time.Millisecond, time.Millisecond
	t.Cleanup(func() { unloadLimit, unloadPoll = prevLimit, prevPoll })
	in, s, root := macHost(t)
	s.fail["launchctl bootout system/"+MacBrokerLabel] = errors.New("operation in progress")
	_, err := in.Purge(context.Background())
	require.ErrorIs(t, err, ErrLeftovers)
	assert.FileExists(t, filepath.Join(root, macDaemonPlist), "nothing is removed from under a job that has not gone")
}

// winSim is a Windows host whose services are the things of its sim.
type winSim struct {
	*sim
	elevated bool
	WinHost
}

func (w *winSim) Elevated() bool { return w.elevated }

// RemoveEventSource removes an event source the sim registered.
func (w *winSim) RemoveEventSource(name string) (bool, error) {
	if !w.has("eventsource:" + name) {
		return false, nil
	}
	w.drop("eventsource:" + name)
	return true, nil
}

// A purge asks only for the folder of the copies; this host has none.
func (w *winSim) ProgramDir() (string, error) { return "", errScript }
func (w *winSim) ServiceExists(name string) (bool, error) {
	return w.has("svc:" + name), nil
}

// fakeNative is the profiles and the CNG key of a Windows host.
type fakeNative struct {
	profiles  []AppContainerEntry
	unreached []string
	key       bool
	deleted   []string
	keyErr    error
}

func (n *fakeNative) AppContainers() ([]AppContainerEntry, []string, error) {
	return append([]AppContainerEntry(nil), n.profiles...), n.unreached, nil
}

func (n *fakeNative) DeleteAppContainer(e AppContainerEntry) (string, error) {
	for i, p := range n.profiles {
		if p == e {
			n.profiles = append(n.profiles[:i], n.profiles[i+1:]...)
			n.deleted = append(n.deleted, e.Name)
			return "deleted", nil
		}
	}
	return "", errors.New("no such profile")
}

func (n *fakeNative) RootKeyExists() (bool, error) { return n.key, nil }
func (n *fakeNative) DeleteRootKey() error {
	if n.keyErr != nil {
		return n.keyErr
	}
	n.key = false
	return nil
}

func winHost(t *testing.T) (*WindowsInstaller, *sim, *fakeNative, string) {
	t.Helper()
	dir := t.TempDir()
	state := filepath.Join(dir, "keylatch")
	mkfile(t, state, "audit/log")
	mkfile(t, dir, WindowsAdminDirName+"/root.sealed")
	s := newSim("svc:keylatch", "svc:keylatch-prompt", "svc:keylatch-sandbox", "eventsource:keylatch", "eventsource:keylatch-prompt", "eventsource:keylatch-sandbox")
	native := &fakeNative{key: true, profiles: []AppContainerEntry{{Hive: "S-1-5-18", Key: "S-1-15-2-1", Name: "keylatch.contained.0123456789abcdef.0123456789ab"}}}
	var out bytes.Buffer
	host := &winSim{sim: s, elevated: true}
	return &WindowsInstaller{Host: host, Run: s, StateRoot: state, Out: &out, Native: native}, s, native, dir
}

func TestWindowsLeftoversNamesEveryKind(t *testing.T) {
	in, _, _, _ := winHost(t)
	left, err := in.Leftovers(context.Background())
	require.NoError(t, err)
	got := kinds(left)
	for _, want := range []string{"service", "presence helper", "sandbox helper", "state", "AppContainer profile", "device root key"} {
		assert.Contains(t, got, want)
	}
}

func TestWindowsPurgeRemovesEverythingAndRunsAgain(t *testing.T) {
	fastUnload(t)
	in, s, native, dir := winHost(t)
	res, err := in.Purge(context.Background())
	require.NoError(t, err)
	assert.Empty(t, res.Leftovers)
	assert.Equal(t, PurgeRemoved, statusOf(res, "sandbox helper", "keylatch-sandbox"))
	assert.Equal(t, PurgeRemoved, statusOf(res, "presence helper", "keylatch-prompt"))
	assert.Equal(t, PurgeRemoved, statusOf(res, "account", `NT SERVICE\keylatch`))
	assert.Equal(t, PurgeRemoved, statusOf(res, "AppContainer profile", "keylatch.contained.0123456789abcdef.0123456789ab"))
	assert.Equal(t, PurgeRemoved, statusOf(res, "device root key", "KeylatchDeviceRoot"))
	for _, name := range []string{"keylatch", "keylatch-prompt", "keylatch-sandbox"} {
		assert.Equal(t, PurgeRemoved, statusOf(res, "event source", name))
	}
	assert.False(t, native.key)
	assert.NoDirExists(t, filepath.Join(dir, "keylatch"))
	assert.NoDirExists(t, filepath.Join(dir, WindowsAdminDirName))
	assert.Contains(t, strings.Join(s.calls, "\n"), "takeown.exe /F")
	for _, c := range s.calls {
		if strings.Contains(c, "takeown.exe") {
			assert.True(t, strings.HasSuffix(c, " /A"), "the Administrators take ownership: %s", c)
			assert.NotContains(t, strings.Fields(c), "/D", "takeown takes /D only with /R")
		}
	}

	again, err := in.Purge(context.Background())
	require.NoError(t, err)
	assert.Equal(t, PurgeMissing, statusOf(again, "service", "keylatch"))
	assert.Equal(t, PurgeMissing, statusOf(again, "state", in.StateRoot))
	assert.Equal(t, PurgeMissing, statusOf(again, "device root key", "KeylatchDeviceRoot"))
	assert.Equal(t, PurgeMissing, statusOf(again, "event source", "keylatch"))
}

func TestWindowsPurgeSaysWhichProfilesItCouldNotReach(t *testing.T) {
	fastUnload(t)
	in, _, native, _ := winHost(t)
	native.unreached = []string{"S-1-5-21-1-2-3-1001"}
	res, err := in.Purge(context.Background())
	require.NoError(t, err)
	var detail string
	for _, it := range res.Items {
		if it.Kind == "AppContainer profile" && it.Status == PurgeKept {
			detail = it.Detail
		}
	}
	assert.Contains(t, detail, "S-1-5-21-1-2-3-1001")
	assert.Contains(t, detail, "the scan does not cover them")
}

func TestWindowsPurgeFailsWhileTheDeviceRootKeyStays(t *testing.T) {
	fastUnload(t)
	in, _, native, _ := winHost(t)
	native.keyErr = errors.New("access denied")
	_, err := in.Purge(context.Background())
	require.ErrorIs(t, err, ErrLeftovers)
	assert.Contains(t, err.Error(), "access denied")
}

func TestWindowsPurgeRemovesALinkAndNeverEntersIt(t *testing.T) {
	fastUnload(t)
	in, s, _, dir := winHost(t)
	outside := filepath.Join(t.TempDir(), "elsewhere")
	mkfile(t, outside, "precious.txt")
	if err := os.Symlink(outside, filepath.Join(in.StateRoot, "audit", "junction")); err != nil {
		t.Skipf("no links here: %v", err)
	}
	_, err := in.Purge(context.Background())
	require.NoError(t, err)
	assert.FileExists(t, filepath.Join(outside, "precious.txt"), "what a link points at is not removed")
	assert.NoDirExists(t, filepath.Join(dir, "keylatch"))
	for _, c := range s.calls {
		assert.NotContains(t, c, outside, "no ownership or access list is changed beyond a link")
		assert.NotContains(t, strings.Fields(c), "/R", "no recursive takeown")
		// takeown refuses /D without /R, so the purge never passes it.
		assert.NotContains(t, strings.Fields(c), "/D", "takeown takes /D only with /R")
		assert.NotContains(t, strings.Fields(c), "/T", "no recursive icacls")
	}
}

func TestLinuxPurgeLeavesFilesAPackageOwns(t *testing.T) {
	in, s, root := linuxHost(t)
	s.things["owned:/"+polkitDest] = true
	s.things["owned:/"+sysusersDest] = true
	left, err := in.Leftovers(context.Background())
	require.NoError(t, err)
	assert.NotContains(t, kinds(left), "polkit policy", "a package's file is not a leftover")
	assert.NotContains(t, kinds(left), "sysusers entry")

	res, err := in.Purge(context.Background())
	require.NoError(t, err)
	assert.Equal(t, PurgeKept, statusOf(res, "polkit policy", "/"+polkitDest))
	assert.Equal(t, PurgeKept, statusOf(res, "sysusers entry", "/"+sysusersDest))
	assert.FileExists(t, filepath.Join(root, polkitDest))
	assert.FileExists(t, filepath.Join(root, sysusersDest))
}

func TestLinuxPurgeNeverDeletesAnAccountItDidNotMake(t *testing.T) {
	for name, passwd := range map[string]string{
		"an ordinary account":      "keylatch:x:1001:1001:Someone:/home/keylatch:/bin/bash",
		"no marker of the install": "keylatch:x:999:988:Other service:/srv:/usr/sbin/nologin",
	} {
		in, s, root := linuxHost(t)
		s.passwd = passwd
		require.NoError(t, os.Remove(filepath.Join(root, sysusersDest)))
		res, err := in.Purge(context.Background())
		require.NoError(t, err, name)
		assert.Equal(t, PurgeKept, statusOf(res, "account", "keylatch"), name)
		assert.NotContains(t, strings.Join(s.calls, "\n"), "userdel", name)
		assert.NotContains(t, strings.Join(s.calls, "\n"), "groupdel", name)
		assert.True(t, s.has("passwd:keylatch"), name)
	}
}

func svcPlist(account string) string {
	return "<plist><dict><key>UserName</key>\n  <string>" + account + "</string></dict></plist>"
}

func TestMacPurgeDeletesAServiceAccountOnlyWhenItsIdAndPlistAgree(t *testing.T) {
	in, s, root := macHost(t)
	s.output["dscl . -list /Users"] = "root\n_keylatch\n_kl_svc_web\n_kl_svc_idrange\n_kl_svc_nameless\n_kl_svc_wrongname\n"
	for _, n := range []string{"web", "idrange", "nameless", "wrongname"} {
		s.things["dscl:/Users/_kl_svc_"+n] = true
		s.things["dscl:/Groups/_kl_svc_"+n] = true
	}
	s.attrs["/Users/_kl_svc_idrange UniqueID"] = "UniqueID: 501\n"
	require.NoError(t, os.WriteFile(filepath.Join(root, macServicePlistPath("", "web")), []byte(svcPlist("_kl_svc_web")), 0o644))
	for _, n := range []string{"idrange", "wrongname"} {
		path := filepath.Join(root, macServicePlistPath("", n))
		require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o755))
		account := "_kl_svc_" + n
		if n == "wrongname" {
			account = "someone_else"
		}
		require.NoError(t, os.WriteFile(path, []byte(svcPlist(account)), 0o644))
	}
	mkfile(t, root, "Library/LaunchDaemons/dev.keylatch.svc.orphan.plist")

	left, err := in.Leftovers(context.Background())
	require.NoError(t, err)
	assert.Contains(t, left, Leftover{"service account", "_kl_svc_web"})
	assert.NotContains(t, left, Leftover{"service account", "_kl_svc_idrange"}, "not ours: not a leftover")
	assert.Contains(t, left, Leftover{"property list", "/Library/LaunchDaemons/dev.keylatch.svc.orphan.plist"})

	res, err := in.Purge(context.Background())
	require.NoError(t, err)
	assert.Equal(t, PurgeRemoved, statusOf(res, "service account", "_kl_svc_web"))
	for _, n := range []string{"_kl_svc_idrange", "_kl_svc_nameless", "_kl_svc_wrongname"} {
		assert.Equal(t, PurgeKept, statusOf(res, "service account", n), n)
		assert.True(t, s.has("dscl:/Users/"+n), "%s is never deleted", n)
	}
	assert.False(t, s.has("dscl:/Users/_kl_svc_web"))
	assert.NoFileExists(t, filepath.Join(root, "Library/LaunchDaemons/dev.keylatch.svc.orphan.plist"))
}

func TestMacPurgeNeverDeletesAKeylatchAccountItDidNotMake(t *testing.T) {
	for name, attrs := range map[string]map[string]string{
		"an id outside the range": {"/Users/_keylatch UniqueID": "UniqueID: 501\n"},
		"another description":     {"/Users/_keylatch RealName": "RealName:\n Somebody\n"},
	} {
		in, s, _ := macHost(t)
		s.attrs = attrs
		res, err := in.Purge(context.Background())
		require.NoError(t, err, name)
		assert.Equal(t, PurgeKept, statusOf(res, "account", MacAccount), name)
		assert.True(t, s.has("dscl:/Users/_keylatch"), name)
		assert.NotContains(t, strings.Join(s.calls, "\n"), "dscl . -delete /Users/_keylatch", name)
	}
}

func TestTheProgramEachServiceRunsIsReadFromItsDefinition(t *testing.T) {
	ctx := context.Background()

	lin := &Installer{Root: t.TempDir(), Run: newSim()}
	require.NoError(t, os.MkdirAll(filepath.Join(lin.Root, "usr/lib/systemd/system"), 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(lin.Root, "usr/lib/systemd/system/keylatchd.service"), []byte("[Service]\nExecStart=!/opt/kl/keylatchd broker\n"), 0o644))
	got, err := lin.DaemonPath(ctx)
	require.NoError(t, err)
	assert.Equal(t, "/opt/kl/keylatchd", got)
	on, err := lin.Installed(ctx)
	require.NoError(t, err)
	assert.False(t, on, "a packaged unit file alone is not a set-up broker")

	root := t.TempDir()
	require.NoError(t, os.MkdirAll(filepath.Join(root, "Library/LaunchDaemons"), 0o755))
	plist := `<plist><dict><key>ProgramArguments</key><array><string>/usr/local/libexec/keylatch/keylatchd</string><string>broker</string></array></dict></plist>`
	require.NoError(t, os.WriteFile(filepath.Join(root, macDaemonPlist), []byte(plist), 0o644))
	mac := &MacInstaller{Root: root, Run: newSim()}
	got, err = mac.DaemonPath(ctx)
	require.NoError(t, err)
	assert.Equal(t, "/usr/local/libexec/keylatch/keylatchd", got)
	on, _ = mac.Installed(ctx)
	assert.True(t, on)

	s := newSim("svc:keylatch")
	s.output["sc.exe qc keylatch"] = "SERVICE_NAME: keylatch\r\n        BINARY_PATH_NAME   : \"C:\\Program Files\\Keylatch\\keylatchd.exe\" broker --service\r\n"
	win := &WindowsInstaller{Host: &winSim{sim: s}, Run: s}
	got, err = win.DaemonPath(ctx)
	require.NoError(t, err)
	assert.Equal(t, `C:\Program Files\Keylatch\keylatchd.exe`, got)
	on, err = win.Installed(ctx)
	require.NoError(t, err)
	assert.True(t, on)
}

func TestWindowsPurgeKeepsAKeyItMayNotDeleteAndSaysWhatToDo(t *testing.T) {
	fastUnload(t)
	in, _, native, _ := winHost(t)
	native.keyErr = ErrRootKeyRefused
	res, err := in.Purge(context.Background())
	require.NoError(t, err, "a kept key is reported, not a failure")
	assert.Empty(t, res.Leftovers)
	var detail string
	for _, it := range res.Items {
		if it.Kind == "device root key" {
			assert.Equal(t, PurgeKept, it.Status)
			detail = it.Detail
		}
	}
	assert.Contains(t, detail, "-delkey KeylatchDeviceRoot")
	assert.True(t, native.key, "nothing tried harder")
}
