package brokerd

import (
	"context"
	"encoding/hex"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keylatch/keylatch/internal/brokerd/keys"
	"github.com/keylatch/keylatch/internal/macright"
	macospkg "github.com/keylatch/keylatch/packaging/macos"
)

type fakeStore struct {
	exists  bool
	created bool
	err     error
}

func (*fakeStore) Name() string          { return "fake keychain" }
func (*fakeStore) Load() ([]byte, error) { return nil, keys.ErrNoRoot }
func (f *fakeStore) Create(io.Reader) (bool, error) {
	f.created = !f.exists && f.err == nil
	return f.created, f.err
}

// macGroupRead is the command that reads the broker group's number.
const macGroupRead = "dscl . -read /Groups/_keylatch PrimaryGroupID"

func macInstaller(t *testing.T, run Runner, store *fakeStore) *MacInstaller {
	t.Helper()
	// Unless a test scripts one, no earlier install left a root in the System
	// keychain.
	if sr, ok := run.(*scriptRunner); ok {
		scripted := false
		for p := range sr.out {
			scripted = scripted || strings.HasPrefix(p, "security find-generic-password")
		}
		if !scripted {
			if sr.fail == nil {
				sr.fail = map[string]error{}
			}
			sr.fail["security find-generic-password"] = errScript
		}
		// Unless a test scripts one, the broker's group is the first free id.
		if _, ok := sr.out[macGroupRead]; !ok {
			if sr.out == nil {
				sr.out = map[string]string{}
			}
			sr.out[macGroupRead] = "PrimaryGroupID: 303\n"
		}
	}
	root := t.TempDir()
	daemon := filepath.Join(root, macLibexec, "keylatchd")
	if err := os.MkdirAll(filepath.Dir(daemon), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(daemon, []byte("bin"), 0o755); err != nil {
		t.Fatal(err)
	}
	return &MacInstaller{
		Root: root, Files: macospkg.Files, Run: run, Euid: func() int { return 0 },
		RootStore: func(string, string, func(string) error) keys.RootStore { return store },
	}
}

func TestMacInstallFreshHost(t *testing.T) {
	run := &scriptRunner{
		fail: map[string]error{"dscl . -read /Users/_keylatch": errScript, "launchctl print": errScript},
		out: map[string]string{
			"dscl . -list /Users UniqueID":        "root 0\n_spotlight 89\n_svc300 300\n_svc301 301\nalice 501\n",
			"dscl . -list /Groups PrimaryGroupID": "wheel 0\n_grp302 302\n",
		},
	}
	store := &fakeStore{}
	in := macInstaller(t, run, store)
	var owned []string
	in.Own = func(p string) error { owned = append(owned, p); return nil }
	res, err := in.Install(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !res.RootCreated || !store.created {
		t.Fatalf("device root not created: %+v", res)
	}
	for _, want := range []string{
		"dscl . -create /Users/_keylatch UniqueID 303",
		"dscl . -create /Groups/_keylatch PrimaryGroupID 303",
		"dscl . -create /Users/_keylatch UserShell /usr/bin/false",
		"dscl . -create /Users/_keylatch IsHidden 1",
		"launchctl bootstrap system " + filepath.Join(in.Root, macDaemonPlist),
		"launchctl enable system/dev.keylatch.broker",
		"security authorizationdb write dev.keylatch.presence",
		"launchctl bootstrap system " + filepath.Join(in.Root, macAuthzPlist),
		"launchctl bootstrap system " + filepath.Join(in.Root, macSandboxPlist),
	} {
		if !run.called(want) {
			t.Errorf("missing command %q in %v", want, run.calls)
		}
	}
	right := string(run.stdin["security authorizationdb write dev.keylatch.presence"])
	for _, want := range []string{
		"<key>session-owner</key>\n  <true/>",
		"<key>shared</key>\n  <false/>",
		"<key>timeout</key>\n  <integer>0</integer>",
		"<key>allow-root</key>\n  <false/>",
		"<key>authenticate-user</key>\n  <true/>",
	} {
		if !strings.Contains(right, want) {
			t.Errorf("the presence right lacks %q:\n%s", want, right)
		}
	}
	// The right asks someone: it is never the allow rule, and the live-right
	// check the helper and doctor make accepts exactly what the installer wrote.
	if strings.Contains(right, "<string>allow</string>") || strings.Contains(right, "<key>rule</key>") {
		t.Errorf("the presence right is a rule:\n%s", right)
	}
	if err := macright.Check([]byte(right)); err != nil {
		t.Errorf("the written right fails the live-right check: %v", err)
	}
	for _, c := range run.calls {
		if strings.Contains(c, "asuser") || strings.Contains(c, "LaunchAgents") {
			t.Errorf("a presence helper in the user's session was set up: %q", c)
		}
	}
	if run.called("launchctl kickstart") {
		t.Error("a fresh install kicked a daemon that was not loaded")
	}
	for _, rel := range []string{macDaemonPlist, macAuthzPlist, macSandboxPlist} {
		if _, err := os.Stat(filepath.Join(in.Root, rel)); err != nil {
			t.Errorf("%s was not installed: %v", rel, err)
		}
	}
	sandbox, err := os.ReadFile(filepath.Join(in.Root, macSandboxPlist))
	if err != nil {
		t.Fatal(err)
	}
	if body := strings.ReplaceAll(string(sandbox), "\r\n", "\n"); strings.Contains(body, macBrokerGIDToken) || !strings.Contains(body, "<key>SockPathGroup</key>\n      <integer>303</integer>") {
		t.Errorf("the sandbox helper's socket is not given to the broker's group:\n%s", body)
	}
	state := filepath.Join(in.Root, macStateDir)
	if _, err := os.Stat(filepath.Join(state, "run")); err == nil {
		t.Error("the state directory has a run directory, which the broker's account could use to replace the socket")
	}
	want := []string{state, filepath.Join(state, "keys")}
	if !slices.Equal(owned, want) {
		t.Fatalf("directories handed to the service account: %v, want %v", owned, want)
	}
}

func TestMacInstallIsRepeatable(t *testing.T) {
	run := &scriptRunner{}
	store := &fakeStore{exists: true}
	in := macInstaller(t, run, store)
	if _, err := in.Install(context.Background()); err != nil {
		t.Fatal(err)
	}
	run.calls = nil
	res, err := in.Install(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if res.RootCreated || len(res.Written) != 0 {
		t.Fatalf("a repeat run wrote: %+v", res)
	}
	if run.called("dscl . -create") {
		t.Fatal("an existing account was recreated")
	}
	if !run.called("launchctl kickstart -k system/dev.keylatch.broker") || run.called("launchctl bootstrap") || run.called("launchctl bootout") {
		t.Fatalf("a loaded daemon must be restarted, not bootstrapped again, and an unchanged sandbox helper left alone: %v", run.calls)
	}
}

// A sandbox helper loaded from a property list that has changed is loaded again:
// launchd keeps the owner and mode of the socket it read, and a group that was
// recreated under another id would otherwise leave the broker locked out.
func TestMacInstallReloadsASandboxHelperWhoseListChanged(t *testing.T) {
	run := &scriptRunner{}
	in := macInstaller(t, run, &fakeStore{exists: true})
	if _, err := in.Install(context.Background()); err != nil {
		t.Fatal(err)
	}
	run.calls = nil
	run.out[macGroupRead] = "PrimaryGroupID: 304\n"
	res, err := in.Install(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(res.Written, macSandboxPlist) || slices.Contains(res.Written, macDaemonPlist) {
		t.Fatalf("written = %v, want only the sandbox helper's list", res.Written)
	}
	unload, load := -1, -1
	for i, c := range run.calls {
		switch c {
		case "launchctl bootout system/dev.keylatch.sandbox":
			unload = i
		case "launchctl bootstrap system " + filepath.Join(in.Root, macSandboxPlist):
			load = i
		}
	}
	if unload < 0 || load < unload {
		t.Fatalf("the helper was not unloaded and then loaded: %v", run.calls)
	}
}

func TestMacInstallRefusals(t *testing.T) {
	in := macInstaller(t, &scriptRunner{}, &fakeStore{})
	in.Euid = func() int { return 501 }
	if _, err := in.Install(context.Background()); !errors.Is(err, ErrNotRoot) {
		t.Fatalf("non-root = %v", err)
	}

	in = macInstaller(t, &scriptRunner{}, &fakeStore{})
	_ = os.Remove(filepath.Join(in.Root, macLibexec, "keylatchd"))
	if _, err := in.Install(context.Background()); err == nil || !strings.Contains(err.Error(), "install the Keylatch package") {
		t.Fatalf("no daemon binary = %v", err)
	}

	in = macInstaller(t, &scriptRunner{}, &fakeStore{err: errScript})
	if _, err := in.Install(context.Background()); !errors.Is(err, errScript) {
		t.Fatalf("a root store failure = %v", err)
	}

	in = macInstaller(t, &scriptRunner{fail: map[string]error{"launchctl bootstrap": errScript, "launchctl print": errScript}}, &fakeStore{})
	if _, err := in.Install(context.Background()); !errors.Is(err, errScript) {
		t.Fatalf("a failed bootstrap = %v", err)
	}

	in = macInstaller(t, &scriptRunner{fail: map[string]error{"dscl . -create /Users/_keylatch UniqueID": errScript, "dscl . -read": errScript}}, &fakeStore{})
	if _, err := in.Install(context.Background()); !errors.Is(err, errScript) {
		t.Fatalf("a failed account creation = %v", err)
	}

	in = macInstaller(t, &scriptRunner{fail: map[string]error{"dscl . -list /Users": errScript, "dscl . -read": errScript}}, &fakeStore{})
	if _, err := in.Install(context.Background()); !errors.Is(err, errScript) {
		t.Fatalf("a failed account listing = %v", err)
	}

	in = macInstaller(t, &scriptRunner{}, &fakeStore{})
	in.Own = func(string) error { return errScript }
	if _, err := in.Install(context.Background()); !errors.Is(err, errScript) {
		t.Fatalf("a failed hand-over = %v", err)
	}

	in = macInstaller(t, &scriptRunner{fail: map[string]error{macGroupRead: errScript}}, &fakeStore{})
	if _, err := in.Install(context.Background()); !errors.Is(err, errScript) {
		t.Fatalf("an unreadable broker group = %v", err)
	}

	for name, out := range map[string]string{"no id": "", "root's group": "PrimaryGroupID: 0\n", "not a number": "PrimaryGroupID: x\n"} {
		in = macInstaller(t, &scriptRunner{out: map[string]string{macGroupRead: out}}, &fakeStore{})
		if _, err := in.Install(context.Background()); err == nil || !strings.Contains(err.Error(), "no usable id") {
			t.Fatalf("a broker group with %s = %v", name, err)
		}
	}

	run := &scriptRunner{fail: map[string]error{"launchctl print": errScript}}
	in = macInstaller(t, run, &fakeStore{})
	run.fail["launchctl bootstrap system "+filepath.Join(in.Root, macSandboxPlist)] = errScript
	if _, err := in.Install(context.Background()); !errors.Is(err, errScript) {
		t.Fatalf("a failed load of the sandbox helper = %v", err)
	}

	in = macInstaller(t, &scriptRunner{fail: map[string]error{"launchctl enable": errScript}}, &fakeStore{})
	if _, err := in.Install(context.Background()); !errors.Is(err, errScript) {
		t.Fatalf("a failed enable = %v", err)
	}

	run = &scriptRunner{}
	in = macInstaller(t, run, &fakeStore{exists: true})
	if _, err := in.Install(context.Background()); err != nil {
		t.Fatal(err)
	}
	run.fail["launchctl kickstart"] = errScript
	if _, err := in.Install(context.Background()); !errors.Is(err, errScript) {
		t.Fatalf("a failed restart = %v", err)
	}
}

func TestMacInstallMovesAKeychainRootIntoTheFile(t *testing.T) {
	secret := strings.Repeat("ab", 32)
	run := &scriptRunner{out: map[string]string{"security find-generic-password": secret + "\n"}}
	in := macInstaller(t, run, &fakeStore{exists: true})
	var owned []string
	in.Own = func(p string) error { owned = append(owned, p); return nil }
	if _, err := in.Install(context.Background()); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(in.Root, macStateDir, "keys", "root.key")
	got, err := os.ReadFile(file)
	if err != nil || hex.EncodeToString(got) != secret {
		t.Fatalf("root file = %x, %v", got, err)
	}
	assertRootFileMode(t, file)
	if !slices.Contains(owned, file) {
		t.Fatalf("the root file was not handed to the service account: %v", owned)
	}
}

func TestMacInstallRefusesToCreateASecondRoot(t *testing.T) {
	run := &scriptRunner{
		out:  map[string]string{"security find-generic-password": ""},
		fail: map[string]error{"security find-generic-password -w": errScript},
	}
	store := &fakeStore{}
	in := macInstaller(t, run, store)
	_, err := in.Install(context.Background())
	if err == nil || !strings.Contains(err.Error(), "xxd -r -p") || !strings.Contains(err.Error(), "no new root was created") {
		t.Fatalf("an unreadable keychain root = %v", err)
	}
	if store.created {
		t.Fatal("a new device root was created next to the keychain one")
	}
}

func TestMacInstallReassertsTheRootFile(t *testing.T) {
	run := &scriptRunner{}
	in := macInstaller(t, run, &fakeStore{exists: true})
	file := filepath.Join(in.Root, macStateDir, "keys", "root.key")
	if err := os.MkdirAll(filepath.Dir(file), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(file, []byte(strings.Repeat("x", 32)), 0o644); err != nil { //nolint:gosec // a loose mode to be corrected
		t.Fatal(err)
	}
	var owned []string
	in.Own = func(p string) error { owned = append(owned, p); return nil }
	if _, err := in.Install(context.Background()); err != nil {
		t.Fatal(err)
	}
	assertRootFileMode(t, file)
	if !slices.Contains(owned, file) {
		t.Fatalf("the root file's owner was not reasserted: %v", owned)
	}
	// The daemon writes its wrapped keys beside the root, so it owns the directory.
	dir := filepath.Dir(file)
	if !slices.Contains(owned, dir) {
		t.Fatalf("the keys directory was not handed to the service account: %v", owned)
	}
	if info, err := os.Stat(dir); err != nil || (runtime.GOOS != "windows" && info.Mode().Perm() != 0o700) {
		t.Fatalf("keys directory: %v, %v; want mode 0700", info, err)
	}
}

// assertRootFileMode checks the root file is read-only. Windows has no POSIX
// modes, so only the read-only bit is checked there; elsewhere the mode is 0400.
func assertRootFileMode(t *testing.T, file string) {
	t.Helper()
	info, err := os.Stat(file)
	if err != nil {
		t.Fatal(err)
	}
	perm := info.Mode().Perm()
	if perm&0o200 != 0 {
		t.Fatalf("root file mode = %v, want it not writable", perm)
	}
	if runtime.GOOS != "windows" && perm != 0o400 {
		t.Fatalf("root file mode = %v, want 0400", perm)
	}
}

func TestFreeServiceID(t *testing.T) {
	if id, err := freeServiceID("", ""); err != nil || id != 300 {
		t.Fatalf("empty = %d, %v", id, err)
	}
	var b strings.Builder
	for i := 300; i <= 399; i++ {
		b.WriteString("x ")
		b.WriteString(strconv.Itoa(i))
		b.WriteString("\n")
	}
	if _, err := freeServiceID(b.String(), ""); err == nil {
		t.Fatal("a full range produced an id")
	}
	if id, _ := freeServiceID("garbage\nname notanumber\n", "g 300"); id != 301 {
		t.Fatalf("a taken group id = %d", id)
	}
}

func TestMacPlistsRunUnderTheServiceAccount(t *testing.T) {
	b, err := macospkg.Files.ReadFile("dev.keylatch.broker.plist")
	if err != nil {
		t.Fatal(err)
	}
	// A Windows checkout may have converted the line endings.
	s := strings.ReplaceAll(string(b), "\r\n", "\n")
	for _, want := range []string{
		"<key>UserName</key>\n  <string>_keylatch</string>",
		"<key>Label</key>\n  <string>dev.keylatch.broker</string>",
		"<string>/usr/local/libexec/keylatch/keylatchd</string>",
		"<key>Umask</key>\n  <integer>63</integer>",
		"<key>Core</key>\n    <integer>0</integer>",
	} {
		if !strings.Contains(s, want) {
			t.Errorf("broker plist lacks %q", want)
		}
	}
	for _, banned := range []string{"EnvironmentVariables", "KEYLATCH_", "<string>root</string>"} {
		if strings.Contains(s, banned) {
			t.Errorf("broker plist contains %q", banned)
		}
	}
}

func TestMacPresenceHelperIsOnDemandAndRoot(t *testing.T) {
	b, err := macospkg.Files.ReadFile("dev.keylatch.authz.plist")
	if err != nil {
		t.Fatal(err)
	}
	s := strings.ReplaceAll(string(b), "\r\n", "\n")
	for _, want := range []string{
		"<key>Label</key>\n  <string>" + MacAuthzLabel + "</string>",
		"<string>" + MacAuthzSocket + "</string>",
		"<string>/usr/local/libexec/keylatch/keylatchd</string>",
		"<string>keylatch-authz-helper</string>",
	} {
		if !strings.Contains(s, want) {
			t.Errorf("helper plist lacks %q", want)
		}
	}
	for _, banned := range []string{"UserName", "KeepAlive", "RunAtLoad", "EnvironmentVariables"} {
		if strings.Contains(strings.ReplaceAll(s, "No RunAtLoad and no KeepAlive", ""), "<key>"+banned+"</key>") {
			t.Errorf("helper plist sets %s: it must run as root and only on demand", banned)
		}
	}
	if len(MacUninstallCommands()) == 0 {
		t.Fatal("no uninstall commands")
	}
}

// The sandbox helper runs as root, only on demand, and its socket is closed to
// every account but the broker's group.
func TestMacSandboxHelperIsOnDemandRootAndItsSocketIsTheBrokersGroups(t *testing.T) {
	b, err := macospkg.Files.ReadFile("dev.keylatch.sandbox.plist")
	if err != nil {
		t.Fatal(err)
	}
	s := strings.ReplaceAll(string(b), "\r\n", "\n")
	for _, want := range []string{
		"<key>Label</key>\n  <string>" + MacSandboxLabel + "</string>",
		"<string>/usr/local/libexec/keylatch/keylatch</string>",
		"<string>keylatch-sandbox-helper</string>",
		"<string>/var/run/dev.keylatch.sandbox.sock</string>",
		"<key>SockPathOwner</key>\n      <integer>0</integer>",
		"<key>SockPathGroup</key>\n      <integer>" + macBrokerGIDToken + "</integer>",
		"<key>SockPathMode</key>\n      <integer>432</integer>",
	} {
		if !strings.Contains(s, want) {
			t.Errorf("sandbox helper plist lacks %q", want)
		}
	}
	for _, banned := range []string{"UserName", "KeepAlive", "RunAtLoad", "EnvironmentVariables"} {
		if strings.Contains(strings.ReplaceAll(s, "No RunAtLoad and no KeepAlive", ""), "<key>"+banned+"</key>") {
			t.Errorf("sandbox helper plist sets %s: it must run as root and only on demand", banned)
		}
	}
}

// launchd makes the broker's socket in /var/run, where only root can write, and
// hands it to the daemon: the property list names that socket and no other, the
// log is outside any directory a socket is in, and the daemon is not told a path
// to bind.
func TestMacBrokerPlistHasLaunchdMakeTheSocket(t *testing.T) {
	body, err := fs.ReadFile(macospkg.Files, MacBrokerLabel+".plist")
	require.NoError(t, err)
	list := string(body)
	for _, want := range []string{
		"<key>Sockets</key>", "<key>Listeners</key>",
		"<string>" + macBrokerSocket + "</string>", "<key>SockPathMode</key>\n      <integer>438</integer>",
		"<string>/var/db/keylatch/broker.log</string>",
	} {
		assert.Contains(t, strings.ReplaceAll(list, "\r\n", "\n"), want)
	}
	assert.NotContains(t, list, "--socket", "the daemon takes the socket launchd made")
	assert.NotContains(t, list, "/var/db/keylatch/run", "no directory of the broker's account holds the socket or the log")
}

// A broker loaded from a property list that has changed is loaded again: launchd
// keeps the sockets it read, so a restart would leave the daemon without the one
// it now expects.
func TestMacInstallReloadsABrokerWhoseListChanged(t *testing.T) {
	run := &scriptRunner{}
	in := macInstaller(t, run, &fakeStore{exists: true})
	_, err := in.Install(context.Background())
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(filepath.Join(in.Root, macDaemonPlist), []byte("an earlier list"), 0o644))
	run.calls = nil
	res, err := in.Install(context.Background())
	require.NoError(t, err)
	assert.True(t, slices.Contains(res.Written, macDaemonPlist))
	unload, load := -1, -1
	for i, c := range run.calls {
		switch {
		case strings.HasPrefix(c, "launchctl bootout system/"+MacBrokerLabel):
			unload = i
		case strings.HasPrefix(c, "launchctl bootstrap system "+filepath.Join(in.Root, macDaemonPlist)):
			load = i
		}
	}
	assert.True(t, unload >= 0 && load > unload, "unloaded then loaded: %v", run.calls)
	assert.False(t, run.called("launchctl kickstart -k system/"+MacBrokerLabel))
}

// An earlier install kept the socket and the log in a directory its account
// owned. The log moves beside the state, and the directory, with whatever socket
// is in it, goes.
func TestMacInstallLeavesTheOldRunDirectory(t *testing.T) {
	run := &scriptRunner{}
	in := macInstaller(t, run, &fakeStore{exists: true})
	old := filepath.Join(in.Root, macStateDir, "run")
	require.NoError(t, os.MkdirAll(old, 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(old, "broker.log"), []byte("earlier log"), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(old, "broker.sock"), nil, 0o600))
	_, err := in.Install(context.Background())
	require.NoError(t, err)
	_, err = os.Stat(old)
	assert.ErrorIs(t, err, fs.ErrNotExist, "the old run directory is gone")
	log, err := os.ReadFile(filepath.Join(in.Root, macStateDir, "broker.log"))
	require.NoError(t, err)
	assert.Equal(t, "earlier log", string(log))
}

func TestMacUninstallRemovesTheSockets(t *testing.T) {
	assert.Contains(t, MacUninstallCommands(), "rm -f "+macBrokerSocket+" "+MacAuthzSocket+" "+macSandboxSocket)
}

// A job that is still being unloaded keeps its sockets, and one removed while it
// is gets made again: every job is unloaded and the wait for that to finish
// comes before any plist or socket is removed.
func TestMacUninstallUnloadsEveryJobAndWaitsBeforeRemovingAnything(t *testing.T) {
	cmds := MacUninstallCommands()
	index := func(prefix string) int {
		for i, c := range cmds {
			if strings.HasPrefix(c, prefix) {
				return i
			}
		}
		t.Fatalf("no command starts %q in %v", prefix, cmds)
		return -1
	}
	wait := index("for i in 1 2 3")
	assert.Equal(t, MacUnloadWait, cmds[wait])
	for _, label := range []string{MacBrokerLabel, MacAuthzLabel, MacSandboxLabel} {
		assert.Less(t, index("launchctl bootout system/"+label), wait, "%s is unloaded before the wait", label)
		assert.Contains(t, MacUnloadWait, label, "and the wait looks at it")
	}
	for _, rm := range []string{"rm /" + macDaemonPlist, "rm /" + macAuthzPlist, "rm /" + macSandboxPlist, "rm -f " + macBrokerSocket} {
		assert.Greater(t, index(rm), wait, "%q comes after the wait", rm)
	}
}

func TestMacUninstallRemovesTheSandboxHelper(t *testing.T) {
	cmds := MacUninstallCommands()
	for _, want := range []string{"launchctl bootout system/dev.keylatch.sandbox", "rm /" + macSandboxPlist, "rm -f " + macBrokerSocket + " " + MacAuthzSocket + " " + macSandboxSocket} {
		if !slices.Contains(cmds, want) {
			t.Errorf("uninstall lacks %q: %v", want, cmds)
		}
	}
}
