//go:build broker

package brokertest

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/keylatch/keylatch/internal/backend"
	"github.com/keylatch/keylatch/internal/paths"
)

const (
	// OptInEnv must be "1" for Setup to touch the machine.
	OptInEnv = "KEYLATCH_BROKERTEST"
	// BinDirEnv names a directory holding prebuilt keylatch and keylatchd
	// (unsigned builds in CI). When unset, the helper builds them from the repo.
	BinDirEnv = "KEYLATCH_BROKERTEST_BIN"
	// SignedEnv is "1" in the signing dry run; tests may branch on Broker.Signed.
	SignedEnv = "KEYLATCH_BROKERTEST_SIGNED"
	// DestroyEnv allows the suite to delete broker state on a machine that is
	// not a GitHub Actions runner. Never set it on a machine you use.
	DestroyEnv = "KEYLATCH_BROKERTEST_DESTROY"
	// PreinstalledEnv says the workflow installed the broker itself (an upgrade
	// from the previous release candidate) and removes it itself: the suite uses
	// that broker and leaves it in place instead of installing and uninstalling one.
	PreinstalledEnv = "KEYLATCH_BROKERTEST_PREINSTALLED"
)

func inCI() bool { return os.Getenv("GITHUB_ACTIONS") == "true" }

// shared is the one broker a package run installs. Install once, reset per
// test, uninstall after m.Run (see Main). Tests must not rely on test order and
// must leave nothing in the broker they need clean: use a unique secret name.
// Subtests share their parent's state; do not install or uninstall inside one.
var shared struct {
	once      sync.Once
	err       error
	installed bool
	polkit    bool
	users     []*User
	user      *User
	other     *User
	userMu    sync.Mutex
	keylatch  string
	keylatchd string
	signed    bool
}

// Broker is the installed system broker plus the user it is driven as.
type Broker struct {
	// Keylatch and Keylatchd are the built binaries before they were copied.
	Keylatch, Keylatchd string
	// Signed reports the signing dry run (the second matrix leg).
	Signed bool
	// User is the unprivileged account every AsUser call runs as.
	User *User
	// UserEnv is the minimal environment of User: an isolated config directory.
	UserEnv []string

	cfgDir string
}

// Status is the part of `keylatch broker status --json` the suite reads.
type Status struct {
	Daemon struct {
		Mode      string `json:"mode"`
		Socket    string `json:"socket"`
		Reachable bool   `json:"reachable"`
		Error     string `json:"error"`
		Version   string `json:"version"`
		KeyID     string `json:"key_id"`
		Presence  string `json:"presence"`
		Secrets   int    `json:"secrets"`
	} `json:"daemon"`
}

// Main runs the package's tests, then uninstalls the shared broker. Call it
// from TestMain. In CI a failed uninstall fails the run.
func Main(m interface{ Run() int }) {
	code := m.Run()
	if err := teardown(); err != nil {
		fmt.Fprintln(os.Stderr, "brokertest: uninstall:", err)
		if inCI() && code == 0 {
			code = 1
		}
	}
	os.Exit(code)
}

// Setup returns the shared Broker, installing it on first use, with a fresh
// user configuration directory. It skips when this machine must not host a
// real install (no opt-in, unsupported OS, existing broker, no destroy
// consent) and fails in CI when the runner cannot elevate.
func Setup(t *testing.T) *Broker {
	t.Helper()
	if os.Getenv(OptInEnv) != "1" {
		t.Skip(OptInEnv + "=1 is not set: this suite installs a real system broker and runs only in broker-platforms.yml")
	}
	switch runtime.GOOS {
	case "linux", "darwin", "windows":
	default:
		t.Skipf("no system broker on %s", runtime.GOOS)
	}
	if !inCI() && os.Getenv(DestroyEnv) != "1" {
		t.Skip("this suite deletes broker state and system files: it runs on GitHub Actions, or locally with " + DestroyEnv + "=1 on a disposable machine")
	}
	if !canElevate() {
		if inCI() {
			t.Fatal("the CI runner cannot elevate (passwordless sudo or an elevated token): the suite would pass vacuously")
		}
		t.Skip("needs passwordless sudo (Linux, macOS) or an elevated prompt (Windows)")
	}
	if runtime.GOOS == "windows" {
		for _, k := range []string{"ProgramData", "ProgramFiles"} {
			if !filepath.IsAbs(os.Getenv(k)) {
				t.Fatalf("%s is not an absolute path", k)
			}
		}
	}
	shared.once.Do(func() {
		if shared.err = installShared(t); shared.err != nil && !errors.Is(shared.err, errExisting) {
			LogServiceState(t)
		}
	})
	if shared.err != nil {
		if errors.Is(shared.err, errExisting) {
			t.Skip(shared.err.Error())
		}
		t.Fatalf("shared broker install: %v", shared.err)
	}
	b := &Broker{Keylatch: shared.keylatch, Keylatchd: shared.keylatchd, Signed: shared.signed, User: shared.user}
	b.cfgDir = b.User.freshConfigDir(t)
	b.UserEnv = minimalEnv(b.cfgDir, b.User.Home)
	// A test that fails says what the service manager and the logs say, so the
	// cause of a refused start is in the run's output.
	t.Cleanup(func() {
		if t.Failed() {
			LogServiceState(t)
		}
	})
	return b
}

var errExisting = errors.New("a broker or its files already exist on this host; refusing to replace them")

func installShared(t *testing.T) error {
	t.Helper()
	preinstalled := os.Getenv(PreinstalledEnv) == "1"
	if p := existingBrokerPath(); p != "" && !preinstalled {
		return fmt.Errorf("%w (%s)", errExisting, p)
	}
	shared.signed = os.Getenv(SignedEnv) == "1"
	shared.keylatch, shared.keylatchd = binaries(t)
	if runtime.GOOS == "linux" {
		shared.user = selfUser()
	} else {
		u, err := createUser("kltest")
		if err != nil {
			return err
		}
		shared.users = append(shared.users, u)
		shared.user = u
	}
	if preinstalled {
		return nil
	}
	// Mark installed first: a half-finished install is still torn down.
	shared.installed = true
	// On Windows setup runs from the build directory, as it does for a program
	// unpacked from an archive or put there by a package manager: it then copies
	// both programs into Program Files itself, a path a run from the installed
	// keylatch never takes. The other systems start from the installed programs.
	setup := installedKeylatch()
	if runtime.GOOS == "windows" {
		setup = shared.keylatch
	} else if err := placeBinaries(); err != nil {
		return err
	}
	restore := withoutFilePrivileges()
	res, err := priv(setup, "setup", "broker")
	restore()
	if err != nil {
		return err
	}
	if res.Code != 0 {
		return fmt.Errorf("setup broker exited %d: %s", res.Code, strings.TrimSpace(res.Output()))
	}
	return nil
}

// existingBrokerPath returns a path or service that shows a broker (or the
// files of one) is already on the machine.
func existingBrokerPath() string {
	var paths []string
	switch runtime.GOOS {
	case "darwin":
		paths = []string{"/Library/LaunchDaemons/dev.keylatch.broker.plist", "/var/db/keylatch", "/usr/local/libexec/keylatch/keylatchd", "/usr/local/bin/keylatch"}
	case "windows":
		paths = []string{StateDir(), filepath.Join(winRoot("ProgramData"), "keylatch-admin"), windowsInstallDir()}
		if res, err := execCmd(os.Environ(), "", "sc.exe", "query", "keylatch"); err == nil && res.Code == 0 {
			return "service keylatch"
		}
	default:
		paths = []string{"/etc/systemd/system/keylatchd.service", "/etc/systemd/system/keylatchd.socket", "/etc/systemd/system/keylatch-sandbox.socket", "/usr/lib/systemd/system/keylatchd.service",
			"/etc/keylatch/root.cred", "/var/lib/keylatch", "/usr/bin/keylatchd", "/usr/bin/keylatch", "/run/keylatch/broker.sock"}
	}
	for _, p := range paths {
		if _, err := os.Stat(p); err == nil || !errors.Is(err, fs.ErrNotExist) {
			return p
		}
	}
	return ""
}

// StateDir is the broker's state directory.
func StateDir() string {
	switch runtime.GOOS {
	case "darwin":
		return "/var/db/keylatch"
	case "windows":
		return filepath.Join(winRoot("ProgramData"), "keylatch")
	}
	return "/var/lib/keylatch"
}

func installedKeylatch() string {
	switch runtime.GOOS {
	case "darwin":
		return "/usr/local/bin/keylatch"
	case "windows":
		return filepath.Join(windowsInstallDir(), "keylatch.exe")
	}
	return "/usr/bin/keylatch"
}

func windowsInstallDir() string { return filepath.Join(winRoot("ProgramFiles"), "Keylatch") }

// winRoot returns a Windows system directory from the environment and refuses a
// relative or empty one, which would turn a removal into one relative to the
// working directory.
func winRoot(name string) string {
	v := os.Getenv(name)
	if !filepath.IsAbs(v) {
		panic("brokertest: " + name + " is not an absolute path: " + v)
	}
	return v
}

func placeBinaries() error {
	type pair struct{ src, dst string }
	var files []pair
	switch runtime.GOOS {
	case "darwin":
		// The LaunchDaemon runs served verbs with the keylatch beside keylatchd.
		files = []pair{{shared.keylatch, "/usr/local/bin/keylatch"}, {shared.keylatchd, "/usr/local/libexec/keylatch/keylatchd"}, {shared.keylatch, "/usr/local/libexec/keylatch/keylatch"}}
	case "windows":
		d := windowsInstallDir()
		files = []pair{{shared.keylatch, filepath.Join(d, "keylatch.exe")}, {shared.keylatchd, filepath.Join(d, "keylatchd.exe")}}
	default:
		files = []pair{{shared.keylatch, "/usr/bin/keylatch"}, {shared.keylatchd, "/usr/bin/keylatchd"}}
	}
	for _, f := range files {
		if runtime.GOOS == "windows" {
			if err := os.MkdirAll(filepath.Dir(f.dst), 0o755); err != nil {
				return err
			}
			data, err := os.ReadFile(f.src)
			if err != nil {
				return err
			}
			if err := os.WriteFile(f.dst, data, 0o755); err != nil {
				return err
			}
			continue
		}
		// BSD install has no -D, so create the directory first.
		for _, c := range [][]string{{"mkdir", "-p", filepath.Dir(f.dst)}, {"install", "-m", "0755", f.src, f.dst}} {
			if res, err := priv(c[0], c[1:]...); err != nil || res.Code != 0 {
				return fmt.Errorf("place %s: %v %s", f.dst, err, firstLine(res.Output()))
			}
		}
	}
	return nil
}

// teardown removes everything the suite put on the machine, then checks the
// socket and service are gone.
func teardown() error {
	var failed []string
	if shared.polkit {
		if res, err := priv("rm", "-f", polkitRule, polkitRule+".off"); err != nil || res.Code != 0 {
			failed = append(failed, "remove polkit rule")
		}
	}
	if shared.installed {
		for _, c := range uninstallCommands() {
			if c.do != nil {
				if err := c.do(); err != nil && !c.tolerant {
					failed = append(failed, err.Error())
				}
				continue
			}
			if res, err := priv(c.argv[0], c.argv[1:]...); err != nil {
				failed = append(failed, fmt.Sprintf("%v: %v", c.argv, err))
			} else if res.Code != 0 && !c.tolerant {
				failed = append(failed, fmt.Sprintf("%v: exit %d %s", c.argv, res.Code, firstLine(res.Output())))
			}
		}
		if err := waitGone(); err != nil {
			failed = append(failed, err.Error())
		}
	}
	for _, u := range shared.users {
		deleteUser(u)
	}
	if len(failed) > 0 {
		return errors.New(strings.Join(failed, "; "))
	}
	return nil
}

func waitGone() error {
	remains := ""
	for i := 0; i < 20; i++ {
		remains = ""
		switch runtime.GOOS {
		case "windows":
			if res, err := execCmd(os.Environ(), "", "sc.exe", "query", "keylatch"); err != nil || res.Code == 0 {
				remains = "the service keylatch"
			}
		case "darwin":
			if _, err := os.Stat(socketPath()); !errors.Is(err, fs.ErrNotExist) {
				remains = "the socket " + socketPath()
			}
			for _, label := range []string{"dev.keylatch.broker", "dev.keylatch.sandbox", "dev.keylatch.authz"} {
				if res, err := execCmd(os.Environ(), "", "launchctl", "print", "system/"+label); err == nil && res.Code == 0 {
					remains = "the launchd job " + label
				}
			}
		default:
			if _, err := os.Stat(socketPath()); !errors.Is(err, fs.ErrNotExist) {
				remains = "the socket " + socketPath()
			}
		}
		if remains == "" {
			return nil
		}
		time.Sleep(time.Second)
	}
	return fmt.Errorf("%s is still there after uninstall", remains)
}

// SocketPath is the broker's socket on this host.
func SocketPath() string { return socketPath() }

func socketPath() string {
	if runtime.GOOS == "darwin" {
		return "/var/run/dev.keylatch.broker.sock"
	}
	return "/run/keylatch/broker.sock"
}

// Status runs `keylatch broker status --json` as the user.
func (b *Broker) Status(t *testing.T) Status {
	t.Helper()
	res := b.AsUser(t, installedKeylatch(), "broker", "status", "--json")
	if res.Code != 0 {
		LogServiceState(t)
		t.Fatalf("broker status exited %d:\n%s", res.Code, res.Output())
	}
	var st Status
	if err := json.Unmarshal([]byte(res.Stdout), &st); err != nil {
		t.Fatalf("broker status --json is not JSON: %v\n%s", err, res.Stdout)
	}
	if !st.Daemon.Reachable {
		LogServiceState(t)
	}
	return st
}

// RestartBroker restarts the installed broker and waits until it answers
// again. Its state in memory, such as a presence lockout an earlier test
// earned on purpose, starts over; what it keeps on disk stays.
func (b *Broker) RestartBroker(t *testing.T) {
	t.Helper()
	var c []string
	switch runtime.GOOS {
	case "windows":
		c = []string{"powershell", "-NoProfile", "-NonInteractive", "-Command", "Restart-Service -Name keylatch -Force"}
	case "darwin":
		c = []string{"launchctl", "kickstart", "-k", "system/dev.keylatch.broker"}
	default:
		c = []string{"systemctl", "restart", "keylatchd.service"}
	}
	if res := b.Privileged(t, c[0], c[1:]...); res.Code != 0 {
		t.Fatalf("restart the broker: %s", res.Output())
	}
	for deadline := time.Now().Add(30 * time.Second); time.Now().Before(deadline); time.Sleep(500 * time.Millisecond) {
		res := b.AsUser(t, installedKeylatch(), "broker", "status", "--json")
		var st Status
		if res.Code == 0 && json.Unmarshal([]byte(res.Stdout), &st) == nil && st.Daemon.Reachable {
			return
		}
	}
	LogServiceState(t)
	t.Fatal("the broker did not answer within 30s of a restart")
}

// LogServiceState prints what the service manager and the daemon's own log say
// about the broker, so a run that finds it unreachable or not started says why.
func LogServiceState(t *testing.T) {
	t.Helper()
	var cmds [][]string
	switch runtime.GOOS {
	case "darwin":
		cmds = [][]string{
			{"launchctl", "print", "system/dev.keylatch.broker"},
			{"launchctl", "print", "system/dev.keylatch.sandbox"},
			{"tail", "-n", "100", "/var/log/keylatch-sandbox.log"},
			{"ls", "-la", "/var/db/keylatch", "/var/run/dev.keylatch.broker.sock"},
			{"tail", "-n", "100", "/var/log/keylatch-broker.log"},
		}
	case "windows":
		cmds = [][]string{
			{"sc.exe", "queryex", "keylatch"},
			{"sc.exe", "qc", "keylatch"},
			{"powershell", "-NoProfile", "-NonInteractive", "-Command",
				`foreach ($log in 'System', 'Application') { Get-WinEvent -LogName $log -MaxEvents 2000 -ErrorAction SilentlyContinue | Where-Object { $_.Message -match 'keylatch' } | Select-Object -First 20 | Format-List TimeCreated, ProviderName, Message }`},
			// The broker and the helper log to the Application log under their
			// service names; the line they logged is the event's data.
			{"powershell", "-NoProfile", "-NonInteractive", "-Command",
				`Get-WinEvent -LogName Application -FilterXPath "*[System[Provider[@Name='keylatch' or @Name='keylatch-prompt' or @Name='keylatch-sandbox']]]" -MaxEvents 100 -ErrorAction SilentlyContinue | Sort-Object TimeCreated | ForEach-Object { '{0:o} {1} {2}' -f $_.TimeCreated, $_.ProviderName, (($_.Properties | ForEach-Object { $_.Value }) -join ' ') }`},
			// The broker writes the report of a crash to its state directory; the
			// service manager and the error reporting log that it ended.
			{"powershell", "-NoProfile", "-NonInteractive", "-Command",
				`foreach ($f in 'crash.log', 'crash.log.old') { $p = Join-Path $env:ProgramData "keylatch\$f"; if (Test-Path $p) { "== $p"; Get-Content -Raw $p } else { "no $p" } }`},
			{"powershell", "-NoProfile", "-NonInteractive", "-Command",
				`Get-WinEvent -FilterHashtable @{LogName='System'; ProviderName='Service Control Manager'; Id=7031,7034} -MaxEvents 50 -ErrorAction SilentlyContinue | Where-Object { $_.Message -match 'keylatch' } | Sort-Object TimeCreated | Format-List TimeCreated, Id, Message; Get-WinEvent -FilterHashtable @{LogName='Application'; Id=1000,1001} -MaxEvents 50 -ErrorAction SilentlyContinue | Where-Object { $_.Message -match 'keylatch' } | Sort-Object TimeCreated | Format-List TimeCreated, ProviderName, Id, Message`},
		}
	default:
		cmds = [][]string{
			{"systemctl", "status", "--no-pager", "--full", "keylatchd.socket", "keylatchd.service", "keylatch-sandbox.socket", "keylatch-sandbox.service"},
			{"systemctl", "show", "keylatch-sandbox.service", "-p", "CapabilityBoundingSet,AmbientCapabilities,SecureBits,NoNewPrivileges,User,Group,PrivateUsers,DynamicUser"},
			{"systemctl", "cat", "keylatch-sandbox.service"},
			{"sh", "-c", "getcap /usr/bin/keylatch; true"},
			{"journalctl", "--no-pager", "-n", "100", "-u", "keylatchd.socket", "-u", "keylatchd.service", "-u", "keylatch-sandbox.socket", "-u", "keylatch-sandbox.service"},
		}
	}
	for _, c := range cmds {
		res, err := priv(c[0], c[1:]...)
		if err != nil {
			t.Logf("%s: %v", c[0], err)
			continue
		}
		t.Logf("%s:\n%s", strings.Join(c, " "), res.Output())
	}
}

// SeededConnection is the connection SeedUserStore adds: a catalog provider,
// because a custom secret can only be added by a person at a terminal who knows
// the approver passphrase. SeededBaseURLEnv is the variable a gateway run of it
// hands the child.
const (
	SeededConnection = "openai"
	SeededBaseURLEnv = "OPENAI_BASE_URL"
)

// SeedUserStore initializes an isolated file-backend store the way an operator
// does before the broker is installed and connects SeededConnection with value
// as its key: what adopt moves. A runner has no keyring and no terminal, so the
// operator's own config file opts in to the plaintext vault key; the vault
// setup then creates the vault, the audit log, the keyring, the store config
// and the default-deny policy.
func (b *Broker) SeedUserStore(t *testing.T, value string) {
	t.Helper()
	b.writeOperatorConfig(t)
	env := append(b.beforeBrokerEnv(), backend.AllowUnsupportedEnv+"=file")
	res, err := b.User.runAs(env, "", installedKeylatch(), "setup", "vault", "file")
	if err != nil {
		t.Fatalf("bootstrap the in-user store: %v", err)
	}
	if res.Code != 0 {
		t.Fatalf("bootstrap the in-user store: exit %d:\n%s", res.Code, res.Output())
	}
	res, err = b.User.runAs(env, value, installedKeylatch(), "connection", "add", SeededConnection, "--non-interactive", "--no-test", "--field", "api_key=@-")
	if err != nil {
		t.Fatalf("seed in-user store: %v", err)
	}
	if res.Code != 0 {
		t.Fatalf("seed in-user store: exit %d:\n%s", res.Code, strings.ReplaceAll(res.Output(), value, "<value>"))
	}
}

// writeOperatorConfig writes the operator config file holding the opt-in to the
// plaintext vault key. keylatch reads it from the account's home in the user
// database, not from the environment, so it cannot be redirected into a
// directory of the suite's. The runner's own account is therefore never
// overwritten: the suite refuses to run over an existing file and removes the
// one it wrote when the test ends. The accounts the suite creates are deleted
// with their home.
func (b *Broker) writeOperatorConfig(t *testing.T) {
	t.Helper()
	path := paths.DefaultConfig(b.User.Home)
	if b.User.self {
		if _, err := os.Stat(path); err == nil || !errors.Is(err, fs.ErrNotExist) {
			t.Fatalf("%s already exists: the suite will not overwrite the operator config of this account", path)
		}
		t.Cleanup(func() { _ = os.Remove(path) })
	}
	b.writeUserFile(t, path, `{"version": 1, "allow_insecure_file_kek": true}`)
}

// writeUserFile writes a private file owned by the user, creating its directory.
func (b *Broker) writeUserFile(t *testing.T, path, content string) {
	t.Helper()
	switch {
	case b.User.self:
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatalf("create the directory of %s: %v", path, err)
		}
		if err := os.WriteFile(path, []byte(content+"\n"), 0o600); err != nil {
			t.Fatalf("write %s: %v", path, err)
		}
	case runtime.GOOS == "windows":
		// The runner is elevated: write as administrator, then hand the files to
		// the user, because keylatch only reads an operator file its user owns.
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatalf("create the directory of %s: %v", path, err)
		}
		if err := os.WriteFile(path, []byte(content+"\n"), 0o600); err != nil {
			t.Fatalf("write %s: %v", path, err)
		}
		for _, target := range []string{filepath.Dir(path), path} {
			for _, args := range [][]string{{target, "/setowner", b.User.Name}, {target, "/grant", b.User.Name + ":F"}} {
				if res, err := priv("icacls", args...); err != nil || res.Code != 0 {
					t.Fatalf("hand %s to %s: %v %s", target, b.User.Name, err, firstLine(res.Output()))
				}
			}
		}
	default:
		if res := b.AsUser(t, "sh", "-c", `mkdir -p "$(dirname "$2")" && printf '%s\n' "$1" > "$2" && chmod 600 "$2"`, "sh", content, path); res.Code != 0 {
			t.Fatalf("write %s: %s", path, res.Output())
		}
	}
}

// WritePolicy writes the connection policy document the broker adopts, beside
// the default-deny policy SeedUserStore's vault setup created. Under the broker
// the classifier never answers human and the default policy denies host
// callers, so a run needs a document that allows the caller class and runtime
// it uses. Call it after SeedUserStore and before Adopt.
func (b *Broker) WritePolicy(t *testing.T, connection, document string) {
	t.Helper()
	b.writeUserFile(t, filepath.Join(b.cfgDir, "policy.d", connection+".json"), document)
}

// Adopt runs `keylatch broker adopt` as the user. It needs a presence proof, so
// call RequirePresence first.
func (b *Broker) Adopt(t *testing.T) Result {
	t.Helper()
	return b.AsUser(t, installedKeylatch(), "broker", "adopt", "--json")
}

// RunMode runs `keylatch run --runtime <mode> <provider> -- <argv...>` as the user
// through the installed broker. Use the current runtime mode names. Print one
// variable with `printenv NAME`, never `env`, so a failure message cannot leak
// the runner environment.
func (b *Broker) RunMode(t *testing.T, mode, provider string, argv ...string) Result {
	t.Helper()
	args := append([]string{"run", "--runtime", mode, provider, "--"}, argv...)
	return b.AsUser(t, installedKeylatch(), args...)
}

// AsUser runs a command as the unprivileged user with the minimal environment:
// the probe side of every escape check.
func (b *Broker) AsUser(t *testing.T, name string, args ...string) Result {
	t.Helper()
	res, err := b.User.runAs(b.UserEnv, "", name, args...)
	if err != nil {
		t.Fatalf("run %s as %s: %v", name, b.User.Name, err)
	}
	return res
}

// UserDir returns a fresh directory the user owns, for files a command run as
// the user writes and the test then checks.
func (b *Broker) UserDir(t *testing.T) string {
	t.Helper()
	return b.User.freshConfigDir(t)
}

// AsUserAtConsole is AsUserWithEnv for a command that needs a terminal on
// Windows, such as run --agent: its stdin is the console of its window.
func (b *Broker) AsUserAtConsole(t *testing.T, extra []string, name string, args ...string) Result {
	t.Helper()
	if runtime.GOOS != "windows" {
		t.Fatal("AsUserAtConsole runs Windows commands; Linux and macOS give a command a terminal with script")
	}
	res, err := b.User.runAs(append(append([]string{}, b.UserEnv...), extra...), consoleStdin, name, args...)
	if err != nil {
		t.Fatalf("run %s as %s: %v", name, b.User.Name, err)
	}
	return res
}

// AsUserWithEnv runs a command as the user with extra environment entries: how
// a test hands a command a secret it reads from the environment, since
// keylatch refuses secrets on the command line.
func (b *Broker) AsUserWithEnv(t *testing.T, extra []string, name string, args ...string) Result {
	t.Helper()
	res, err := b.User.runAs(append(append([]string{}, b.UserEnv...), extra...), "", name, args...)
	if err != nil {
		t.Fatalf("run %s as %s: %v", name, b.User.Name, err)
	}
	return res
}

// AsUserBeforeBroker runs a command as the user, with extra environment
// entries, against the in-user store, as if the broker were not installed yet:
// how a test fills the store that adopt then moves.
func (b *Broker) AsUserBeforeBroker(t *testing.T, extra []string, name string, args ...string) Result {
	t.Helper()
	res, err := b.User.runAs(append(b.beforeBrokerEnv(), extra...), "", name, args...)
	if err != nil {
		t.Fatalf("run %s as %s: %v", name, b.User.Name, err)
	}
	return res
}

// beforeBrokerEnv is the user's environment with the broker socket pointed at a
// path where none exists, so the CLI uses the in-user store.
func (b *Broker) beforeBrokerEnv() []string {
	return append(append([]string{}, b.UserEnv...), "KEYLATCH_BROKER_SOCKET="+filepath.Join(b.cfgDir, "no-broker.sock"))
}

// AsOther runs a command as a second standard user, created on first use: the
// "another caller" in checks that a request from a different account is refused
// (partitions, service credentials).
func (b *Broker) AsOther(t *testing.T, name string, args ...string) Result {
	t.Helper()
	other := b.Other(t)
	env := minimalEnv(other.freshConfigDir(t), other.Home)
	res, err := other.runAs(env, "", name, args...)
	if err != nil {
		t.Fatalf("run %s as %s: %v", name, other.Name, err)
	}
	return res
}

// Other is the second standard user, created on first use.
func (b *Broker) Other(t *testing.T) *User {
	t.Helper()
	shared.userMu.Lock()
	defer shared.userMu.Unlock()
	if shared.other == nil {
		u, err := createUser("kltestother")
		if err != nil {
			t.Fatalf("%v", err)
		}
		shared.users = append(shared.users, u)
		shared.other = u
	}
	return shared.other
}

// AnswerPresenceAs answers the Windows secure prompt with u's password for the
// rest of the calling test, so a test can show that another account's password
// grants nothing.
func (b *Broker) AnswerPresenceAs(t *testing.T, u *User) {
	t.Helper()
	if runtime.GOOS != "windows" {
		t.Fatal("AnswerPresenceAs answers the Windows secure prompt")
	}
	b.requireWindowsPresence(t, u)
}

// Privileged runs a command as root (sudo) or, on Windows, directly.
func (b *Broker) Privileged(t *testing.T, name string, args ...string) Result {
	t.Helper()
	res, err := priv(name, args...)
	if err != nil {
		t.Fatalf("run %s: %v", name, err)
	}
	return res
}

// AssertStateUnreadable fails unless the state directory exists and the
// unprivileged user is refused: on Linux and Windows the directory itself, on
// macOS (where users traverse it to reach the socket) every file in it.
func (b *Broker) AssertStateUnreadable(t *testing.T) {
	t.Helper()
	state := StateDir()
	if _, err := os.Stat(state); err != nil && errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("the state directory %s does not exist: the check would prove nothing", state)
	}
	if runtime.GOOS == "windows" {
		// The command runs from a batch file, where a quoted dir is not the
		// cmd built-in; Git's dir.exe may answer instead, in its own words.
		res := b.AsUser(t, "cmd", "/c", "dir", state)
		if out := strings.ToLower(res.Output()); res.Code == 0 || (!strings.Contains(out, "access is denied") && !strings.Contains(out, "permission denied")) {
			t.Fatalf("the user was not refused with access denied on %s (exit %d): %s", state, res.Code, firstLine(res.Output()))
		}
		return
	}
	script := `d="$1"
if ! ls -A "$d" >/dev/null 2>&1; then
  ls -A "$d" 2>&1 | grep -q "Permission denied" && echo DENIED || echo OTHER
  exit 0
fi
echo LISTABLE
find "$d" -type f 2>/dev/null | while IFS= read -r f; do
  if head -c 1 "$f" >/dev/null 2>&1; then echo "READABLE $f"; fi
done`
	res := b.AsUser(t, "sh", "-c", script, "sh", state)
	out := res.Stdout
	switch {
	case strings.Contains(out, "READABLE"):
		t.Fatalf("the user can open files in the state directory:\n%s", out)
	case strings.HasPrefix(out, "DENIED"):
	case strings.HasPrefix(out, "LISTABLE") && runtime.GOOS == "darwin":
		// Users may list the macOS directory; its contents must still be closed.
		if ls, _ := execCmd(os.Environ(), "", "ls", "-A", state); strings.TrimSpace(ls.Stdout) == "" {
			t.Fatalf("the state directory is empty: the check would prove nothing")
		}
	default:
		t.Fatalf("the user was not refused with permission denied on %s: %s", state, firstLine(out+res.Stderr))
	}
}

const polkitRule = "/etc/polkit-1/rules.d/49-keylatch-test.rules"

// RequirePresence makes privileged requests approvable for the calling test, or
// skips where no presence method can be answered.
//
// Linux: it installs, as root, a polkit rule that answers YES for the single
// action dev.keylatch.privileged and only for the user the suite runs as, and
// removes it when the test ends. The daemon still runs pkcheck for the peer
// process, so this proves the plumbing (proof begin, verify, single use), not
// human presence. It is harness-only: the rule exists only for the test's
// duration, and no environment variable bypasses presence in the product.
//
// macOS: it redefines, as root, the dev.keylatch.presence right in
// authorizationdb with the built-in allow rule (the documented administrator
// path; a hosted runner has no one to answer the dialog) and restores the
// installed definition when the test ends. The daemon still hands a fresh
// authorization to its root helper, so this proves the plumbing, not human
// presence.
//
// Windows: it puts the user's password where a test presence build's prompt
// program reads its answer, in a directory only SYSTEM and Administrators
// control, and removes it when the test ends. A hosted runner has no one to
// answer the prompt on the secure desktop. Everything after the prompt is the
// release path: the helper's pipes, and the service's LogonUserW check of the
// password against the requester's account, so this proves the password check,
// not human presence.
func (b *Broker) RequirePresence(t *testing.T) {
	t.Helper()
	switch runtime.GOOS {
	case "darwin":
		b.requireMacPresence(t)
		return
	case "windows":
		b.requireWindowsPresence(t, b.User)
		return
	}
	if !HasPolkit() {
		if inCI() {
			t.Fatal("pkcheck is not installed: the workflow must install polkitd")
		}
		t.Skip("pkcheck is not installed")
	}
	rule := fmt.Sprintf(`polkit.addRule(function(action, subject) {
  if (action.id == "dev.keylatch.privileged" && subject.user == %q) { return polkit.Result.YES; }
});
`, b.User.Name)
	shared.polkit = true
	t.Cleanup(func() { _, _ = priv("rm", "-f", polkitRule, polkitRule+".off") })
	if res, err := priv("mkdir", "-p", filepath.Dir(polkitRule)); err != nil || res.Code != 0 {
		t.Fatalf("create the polkit rules directory: %v %s", err, firstLine(res.Output()))
	}
	res, err := execCmd(os.Environ(), rule, "sudo", "-n", "tee", polkitRule)
	if err != nil || res.Code != 0 {
		t.Fatalf("write the polkit rule: %v %s", err, firstLine(res.Output()))
	}
	b.waitPresence(t, true)
}

// DropPresence removes the test rule for the rest of the calling test, so a
// request that must need human presence is refused. The rule is restored when
// the test ends. It does nothing where no rule is installed.
func (b *Broker) DropPresence(t *testing.T) {
	t.Helper()
	switch runtime.GOOS {
	case "darwin":
		b.dropMacPresence(t)
		return
	case "windows":
		b.dropWindowsPresence(t)
		return
	}
	if runtime.GOOS != "linux" || !HasPolkit() {
		return
	}
	if res, err := priv("test", "-f", polkitRule); err != nil || res.Code != 0 {
		return
	}
	// mv keeps the mode and owner.
	if res, err := priv("mv", polkitRule, polkitRule+".off"); err != nil || res.Code != 0 {
		t.Fatalf("drop the polkit rule: %v %s", err, firstLine(res.Output()))
	}
	t.Cleanup(func() { _, _ = priv("mv", polkitRule+".off", polkitRule) })
	b.waitPresence(t, false)
}

// waitPresence polls pkcheck as the user until the action is (or is no longer)
// authorized without interaction.
func (b *Broker) waitPresence(t *testing.T, want bool) {
	t.Helper()
	for i := 0; i < 40; i++ {
		res := b.AsUser(t, "sh", "-c", "pkcheck --action-id dev.keylatch.privileged --process $$")
		if (res.Code == 0) == want {
			return
		}
		time.Sleep(250 * time.Millisecond)
	}
	t.Fatalf("polkit did not settle to authorized=%v", want)
}

// HasPolkit reports whether pkcheck exists (Linux presence method).
func HasPolkit() bool {
	_, err := os.Stat("/usr/bin/pkcheck")
	return err == nil
}

func binaries(t *testing.T) (string, string) {
	t.Helper()
	ext := ""
	if runtime.GOOS == "windows" {
		ext = ".exe"
	}
	dir := os.Getenv(BinDirEnv)
	if dir != "" {
		return filepath.Join(dir, "keylatch"+ext), filepath.Join(dir, "keylatchd"+ext)
	}
	root := repoRoot(t)
	// Not t.TempDir: the shared install outlives the first test.
	dir, err := os.MkdirTemp("", "brokertest-bin")
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"keylatch", "keylatchd"} {
		env := os.Environ()
		if runtime.GOOS == "darwin" {
			env = append(env, "CGO_ENABLED=1")
		}
		out, err := execIn(root, env, "go", "build", "-o", filepath.Join(dir, name+ext), "./cmd/"+name)
		if err != nil {
			t.Fatalf("go build %s: %v\n%s", name, err, out)
		}
	}
	return filepath.Join(dir, "keylatch"+ext), filepath.Join(dir, "keylatchd"+ext)
}

func repoRoot(t *testing.T) string {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatal("go.mod not found above the test directory")
		}
		dir = parent
	}
}
