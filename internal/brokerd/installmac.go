package brokerd

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/keylatch/keylatch/internal/brokerd/keys"
	"github.com/keylatch/keylatch/internal/macright"
)

// Locations of the macOS broker, relative to the host root.
const (
	MacBrokerLabel = "dev.keylatch.broker"
	// MacAuthzLabel is the launchd job of the root helper that evaluates the
	// presence right, and MacAuthzSocket the socket that job owns.
	MacAuthzLabel  = "dev.keylatch.authz"
	MacAuthzSocket = "/var/run/dev.keylatch.authz.sock"
	// MacSandboxLabel is the launchd job of the root helper that starts contained
	// runs as the user they are for.
	MacSandboxLabel = "dev.keylatch.sandbox"
	// MacPresenceRight is the right the installer defines in authorizationdb.
	MacPresenceRight = macright.Name
	// MacAccount is the service account the LaunchDaemon runs under.
	MacAccount = "_keylatch"

	macDaemonPlist  = "Library/LaunchDaemons/" + MacBrokerLabel + ".plist"
	macAuthzPlist   = "Library/LaunchDaemons/" + MacAuthzLabel + ".plist"
	macSandboxPlist = "Library/LaunchDaemons/" + MacSandboxLabel + ".plist"
	// macBrokerSocket is the socket the broker's job owns, made by launchd in
	// /var/run, which only root can write.
	macBrokerSocket = "/var/run/dev.keylatch.broker.sock"
	// macSandboxSocket is the socket the sandbox helper's job owns.
	macSandboxSocket = "/var/run/dev.keylatch.sandbox.sock"
	// macBrokerGIDToken stands for the broker account's group in the sandbox
	// helper's property list, where the socket's group has to be a number.
	macBrokerGIDToken = "@BROKER_GID@"
	macLibexec        = "usr/local/libexec/keylatch"
	macStateDir       = "var/db/keylatch"
	macFirstSvcID     = 300
	macLastSvcID      = 399
)

// MacInstaller puts the broker on a Mac: the _keylatch account, the state
// directory it owns, the device root (a file; an earlier install's System
// keychain root is moved into it), the presence right and its root helper, the
// sandbox helper and the LaunchDaemon, then starts it. It never replaces an
// existing device root.
type MacInstaller struct {
	// Root is the filesystem root; "/" on a real host.
	Root string
	// Files holds the property lists (macospkg.Files).
	Files fs.FS
	Run   Runner
	Euid  func() int
	Rand  io.Reader
	Out   io.Writer
	// Own hands a path to the service account; nil leaves ownership alone
	// (tests run unprivileged).
	Own func(path string) error
	// RootStore keeps the device root; it receives the daemon path and the
	// ownership hook.
	RootStore func(stateDir, daemon string, own func(string) error) keys.RootStore
}

func (in *MacInstaller) path(rel string) string { return filepath.Join(in.Root, rel) }

// Install runs the installation. It is safe to run again. Presence needs no
// helper in the user's session: it defines the dev.keylatch.presence right and
// loads the root helper that evaluates it.
func (in *MacInstaller) Install(ctx context.Context) (InstallResult, error) {
	var res InstallResult
	if in.Euid() != 0 {
		return res, ErrNotRoot
	}
	run := func(name string, args ...string) ([]byte, error) {
		res.Commands = append(res.Commands, strings.Join(append([]string{name}, args...), " "))
		return in.Run.Run(ctx, nil, name, args...)
	}
	daemon := in.path(macLibexec + "/keylatchd")
	if info, err := os.Stat(daemon); err != nil || info.IsDir() {
		return res, fmt.Errorf("the keylatchd binary is not at /%s: install the Keylatch package first", macLibexec)
	}
	// The root sandbox helper runs this program: it, and the directories on the
	// way to it, must be root's and closed to writers. Tests run on a root of
	// their own, unprivileged.
	if in.Root == "/" {
		if err := verifyRootOwned(in.path(macLibexec+"/keylatch"), in.Root, 0); err != nil {
			return res, err
		}
	}
	if err := in.ensureAccount(ctx, run); err != nil {
		return res, err
	}
	state := in.path(macStateDir)
	if err := os.MkdirAll(state, 0o755); err != nil { //nolint:gosec // G301: the state directory's own entries are private
		return res, err
	}
	if in.Own != nil {
		if err := in.Own(state); err != nil {
			return res, fmt.Errorf("give %s to %s: %w", state, MacAccount, err)
		}
	}
	if err := in.leaveOldRunDir(state); err != nil {
		return res, err
	}
	if err := in.migrateKeychainRoot(state, run); err != nil {
		return res, err
	}
	store := in.RootStore
	if store == nil {
		store = defaultRootStore
	}
	rootStore := store(state, "/"+macLibexec+"/keylatchd", in.Own)
	created, err := rootStore.Create(in.Rand)
	if err != nil {
		return res, fmt.Errorf("create the device root: %w", err)
	}
	if created {
		res.RootCreated = true
		res.Written = append(res.Written, "device root ("+rootStore.Name()+")")
	} else {
		res.Kept = append(res.Kept, "device root")
	}
	if err := in.reassertRootFile(state); err != nil {
		return res, err
	}
	gid, err := in.brokerGID(run)
	if err != nil {
		return res, err
	}
	for _, p := range []struct{ src, dest string }{
		{MacBrokerLabel + ".plist", macDaemonPlist},
		{MacAuthzLabel + ".plist", macAuthzPlist},
		{MacSandboxLabel + ".plist", macSandboxPlist},
	} {
		body, err := fs.ReadFile(in.Files, p.src)
		if err != nil {
			return res, err
		}
		if err := in.write(&res, p.dest, bytes.ReplaceAll(body, []byte(macBrokerGIDToken), []byte(gid))); err != nil {
			return res, err
		}
	}
	if err := in.defineRight(ctx, &res); err != nil {
		return res, err
	}
	if err := in.loadAuthzHelper(run); err != nil {
		return res, err
	}
	if err := in.loadSandboxHelper(run, slices.Contains(res.Written, macSandboxPlist)); err != nil {
		return res, err
	}
	if err := in.loadBroker(run, slices.Contains(res.Written, macDaemonPlist)); err != nil {
		return res, err
	}
	if _, err := run("launchctl", "enable", "system/"+MacBrokerLabel); err != nil {
		return res, fmt.Errorf("enable the LaunchDaemon: %w", err)
	}
	return res, nil
}

// leaveOldRunDir moves an earlier install's layout out of the way: its socket
// directory belonged to the broker's account, which could replace the socket in
// it. The log goes beside the state, and the socket and the directory are
// removed.
func (in *MacInstaller) leaveOldRunDir(state string) error {
	old := filepath.Join(state, "run")
	if _, err := os.Lstat(old); err != nil {
		return nil
	}
	if _, err := os.Lstat(filepath.Join(state, "broker.log")); err != nil {
		if err := os.Rename(filepath.Join(old, "broker.log"), filepath.Join(state, "broker.log")); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return fmt.Errorf("move the broker's log out of %s: %w", old, err)
		}
	}
	if err := os.RemoveAll(old); err != nil {
		return fmt.Errorf("remove %s: %w", old, err)
	}
	return nil
}

// loadBroker registers the daemon's launchd job or restarts it. A job loaded from
// a property list that has since changed is loaded again, because launchd keeps
// the sockets it read.
func (in *MacInstaller) loadBroker(run func(string, ...string) ([]byte, error), rewritten bool) error {
	_, err := run("launchctl", "print", "system/"+MacBrokerLabel)
	switch {
	case err != nil:
	case rewritten:
		if _, err := run("launchctl", "bootout", "system/"+MacBrokerLabel); err != nil {
			return fmt.Errorf("unload the LaunchDaemon: %w", err)
		}
	default:
		if _, err := run("launchctl", "kickstart", "-k", "system/"+MacBrokerLabel); err != nil {
			return fmt.Errorf("restart the LaunchDaemon: %w", err)
		}
		return nil
	}
	if _, err := run("launchctl", "bootstrap", "system", in.path(macDaemonPlist)); err != nil {
		return fmt.Errorf("load the LaunchDaemon: %w", err)
	}
	return nil
}

// ensureAccount creates the _keylatch group and user unless they exist. Service
// accounts live below 500; the first free id in 300..399 is used for both.
func (in *MacInstaller) ensureAccount(ctx context.Context, run func(string, ...string) ([]byte, error)) error {
	if _, err := run("dscl", ".", "-read", "/Users/"+MacAccount, "UniqueID"); err == nil {
		return nil
	}
	list, err := run("dscl", ".", "-list", "/Users", "UniqueID")
	if err != nil {
		return fmt.Errorf("list accounts: %w", err)
	}
	groups, err := run("dscl", ".", "-list", "/Groups", "PrimaryGroupID")
	if err != nil {
		return fmt.Errorf("list groups: %w", err)
	}
	id, err := freeServiceID(string(list), string(groups))
	if err != nil {
		return err
	}
	sid := strconv.Itoa(id)
	for _, c := range [][]string{
		{".", "-create", "/Groups/" + MacAccount},
		{".", "-create", "/Groups/" + MacAccount, "PrimaryGroupID", sid},
		{".", "-create", "/Groups/" + MacAccount, "RealName", "Keylatch broker"},
		{".", "-create", "/Users/" + MacAccount},
		{".", "-create", "/Users/" + MacAccount, "UniqueID", sid},
		{".", "-create", "/Users/" + MacAccount, "PrimaryGroupID", sid},
		{".", "-create", "/Users/" + MacAccount, "UserShell", "/usr/bin/false"},
		{".", "-create", "/Users/" + MacAccount, "RealName", "Keylatch broker"},
		{".", "-create", "/Users/" + MacAccount, "NFSHomeDirectory", "/var/empty"},
		{".", "-create", "/Users/" + MacAccount, "IsHidden", "1"},
		{".", "-create", "/Users/" + MacAccount, "Password", "*"},
	} {
		if _, err := run("dscl", c...); err != nil {
			return fmt.Errorf("create the %s account: %w", MacAccount, err)
		}
	}
	return nil
}

// brokerGID reads the number of the _keylatch group, which owns the sandbox
// helper's socket.
func (in *MacInstaller) brokerGID(run func(string, ...string) ([]byte, error)) (string, error) {
	out, err := run("dscl", ".", "-read", "/Groups/"+MacAccount, "PrimaryGroupID")
	if err != nil {
		return "", fmt.Errorf("read the %s group: %w", MacAccount, err)
	}
	_, id, _ := strings.Cut(strings.TrimSpace(string(out)), ":")
	id = strings.TrimSpace(id)
	if n, err := strconv.Atoi(id); err != nil || n <= 0 {
		return "", fmt.Errorf("the %s group has no usable id: %q", MacAccount, strings.TrimSpace(string(out)))
	}
	return id, nil
}

// freeServiceID returns the lowest id in the service range that no listed user
// or group holds. Each listing is "name id" per line.
func freeServiceID(users, groups string) (int, error) {
	taken := map[int]bool{}
	for _, listing := range []string{users, groups} {
		for _, line := range strings.Split(listing, "\n") {
			f := strings.Fields(line)
			if len(f) < 2 {
				continue
			}
			if n, err := strconv.Atoi(f[len(f)-1]); err == nil {
				taken[n] = true
			}
		}
	}
	for id := macFirstSvcID; id <= macLastSvcID; id++ {
		if !taken[id] {
			return id, nil
		}
	}
	return 0, errors.New("no free service account id between 300 and 399")
}

// write installs body at dest unless identical content is already there. The
// property list must be root-owned and not writable by others, or launchd
// refuses it.
func (in *MacInstaller) write(res *InstallResult, dest string, body []byte) error {
	full := in.path(dest)
	if cur, err := os.ReadFile(full); err == nil && bytes.Equal(cur, body) { //nolint:gosec // G304: a path under the installer's root
		res.Kept = append(res.Kept, dest)
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil { //nolint:gosec // G301: system directories
		return err
	}
	if err := os.WriteFile(full, body, 0o644); err != nil { //nolint:gosec // G306: launchd requires a world-readable, root-owned plist
		return err
	}
	res.Written = append(res.Written, dest)
	return nil
}

const (
	macKeychainRootService = "dev.keylatch.broker.root"
	macSystemKeychain      = "/Library/Keychains/System.keychain"
	macRootMinLen          = 32
)

func (in *MacInstaller) rootFile(state string) string {
	return filepath.Join(state, "keys", "root.key")
}

// migrateKeychainRoot moves a device root that an earlier build kept in the
// System keychain into the root file, before anything else could create a new
// one. Every key is wrapped by the root, so a second root would orphan them.
// When the item cannot be read here (its access list names only the earlier
// binary), the install stops and prints the command that moves it.
func (in *MacInstaller) migrateKeychainRoot(state string, run func(string, ...string) ([]byte, error)) error {
	file := in.rootFile(state)
	if _, err := os.Stat(file); err == nil {
		return nil
	}
	if _, err := run("security", "find-generic-password", "-s", macKeychainRootService, "-a", keys.CredentialName, macSystemKeychain); err != nil {
		return nil
	}
	out, err := run("security", "find-generic-password", "-w", "-s", macKeychainRootService, "-a", keys.CredentialName, macSystemKeychain)
	root, derr := hex.DecodeString(strings.TrimSpace(string(out)))
	defer clear(root)
	if err != nil || derr != nil || len(root) < macRootMinLen {
		return fmt.Errorf("the device root of an earlier install is in the System keychain and could not be read here, so no new root was created. "+
			"Move it, then run this install again: sudo sh -c 'mkdir -p %[1]s && chmod 700 %[1]s && security find-generic-password -w -s %[2]s -a %[3]s %[4]s | xxd -r -p > %[5]s && chown %[6]s %[1]s %[5]s && chmod 400 %[5]s'",
			filepath.Dir(file), macKeychainRootService, keys.CredentialName, macSystemKeychain, file, MacAccount)
	}
	dir := filepath.Dir(file)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	if err := os.WriteFile(file, root, 0o400); err != nil {
		return fmt.Errorf("write the device root file: %w", err)
	}
	if in.Own != nil {
		for _, p := range []string{dir, file} {
			if err := in.Own(p); err != nil {
				return fmt.Errorf("give %s to %s: %w", p, MacAccount, err)
			}
		}
	}
	back, err := os.ReadFile(file) //nolint:gosec // G304: the installer's own path
	defer clear(back)
	if err != nil || !bytes.Equal(back, root) {
		return errors.New("the migrated device root file does not read back as the keychain item")
	}
	return nil
}

// reassertRootFile gives the keys directory to the daemon at mode 0700, since
// the daemon writes its wrapped keys beside the root, and puts the root file
// back to mode 0400 and the daemon's ownership on every install, whatever they
// were left as.
func (in *MacInstaller) reassertRootFile(state string) error {
	file := in.rootFile(state)
	dir := filepath.Dir(file)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	if err := os.Chmod(dir, 0o700); err != nil { //nolint:gosec // G302: a directory needs its execute bit to be entered; 0700 is owner-only
		return err
	}
	if in.Own != nil {
		if err := in.Own(dir); err != nil {
			return fmt.Errorf("give %s to %s: %w", dir, MacAccount, err)
		}
	}
	info, err := os.Stat(file)
	if err != nil || !info.Mode().IsRegular() {
		return nil
	}
	if err := os.Chmod(file, 0o400); err != nil {
		return err
	}
	if in.Own != nil {
		if err := in.Own(file); err != nil {
			return fmt.Errorf("give %s to %s: %w", file, MacAccount, err)
		}
	}
	return nil
}

// defineRight writes the presence right into authorizationdb, replacing a
// right of the same name that drifted.
func (in *MacInstaller) defineRight(ctx context.Context, res *InstallResult) error {
	_, readErr := in.Run.Run(ctx, nil, "security", "authorizationdb", "read", MacPresenceRight)
	res.Commands = append(res.Commands, "security authorizationdb write "+MacPresenceRight)
	if _, err := in.Run.Run(ctx, []byte(macright.Plist), "security", "authorizationdb", "write", MacPresenceRight); err != nil {
		return fmt.Errorf("define the %s right: %w", MacPresenceRight, err)
	}
	if readErr == nil {
		res.Kept = append(res.Kept, "authorization right "+MacPresenceRight)
	} else {
		res.Written = append(res.Written, "authorization right "+MacPresenceRight)
	}
	return nil
}

// loadAuthzHelper registers the helper's launchd job, which owns the socket
// and starts the helper when the daemon connects. It is never kept running.
func (in *MacInstaller) loadAuthzHelper(run func(string, ...string) ([]byte, error)) error {
	if _, err := run("launchctl", "print", "system/"+MacAuthzLabel); err == nil {
		return nil
	}
	if _, err := run("launchctl", "bootstrap", "system", in.path(macAuthzPlist)); err != nil {
		return fmt.Errorf("load the presence helper: %w", err)
	}
	return nil
}

// loadSandboxHelper registers the sandbox helper's launchd job, which owns the
// socket and starts the helper when the broker connects. A job that is loaded
// from a property list that has since changed is loaded again, because launchd
// keeps the socket's owner and mode it read.
func (in *MacInstaller) loadSandboxHelper(run func(string, ...string) ([]byte, error), rewritten bool) error {
	_, err := run("launchctl", "print", "system/"+MacSandboxLabel)
	loaded := err == nil
	if loaded && !rewritten {
		return nil
	}
	if loaded {
		if _, err := run("launchctl", "bootout", "system/"+MacSandboxLabel); err != nil {
			return fmt.Errorf("unload the sandbox helper: %w", err)
		}
	}
	if _, err := run("launchctl", "bootstrap", "system", in.path(macSandboxPlist)); err != nil {
		return fmt.Errorf("load the sandbox helper: %w", err)
	}
	return nil
}

// MacUnloadWait is the command that waits, a few seconds at most, until launchd
// reports none of the broker's jobs loaded. A job that is still being unloaded
// keeps its sockets, and one removed while it does is made again.
const MacUnloadWait = `for i in 1 2 3 4 5 6 7 8 9 10; do up=0; for l in ` + MacBrokerLabel + ` ` + MacAuthzLabel + ` ` + MacSandboxLabel +
	`; do launchctl print system/$l >/dev/null 2>&1 && up=1; done; [ $up = 0 ] && break; sleep 1; done`

// MacUninstallCommands lists what removes the broker, in the order it is done,
// each a shell command; the CLI prints them. Every job is unloaded and the wait
// for that to finish comes before anything it holds is removed.
func MacUninstallCommands() []string {
	return []string{
		"launchctl bootout system/" + MacBrokerLabel,
		"launchctl bootout system/" + MacAuthzLabel,
		"launchctl bootout system/" + MacSandboxLabel,
		MacUnloadWait,
		"security authorizationdb remove " + MacPresenceRight,
		"rm /" + macDaemonPlist,
		"rm /" + macAuthzPlist,
		"rm /" + macSandboxPlist,
		"rm -f " + macBrokerSocket + " " + MacAuthzSocket + " " + macSandboxSocket,
		macServicesUninstall,
	}
}
