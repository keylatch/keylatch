package brokerd

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math"
	"os"
	"os/exec"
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
	// macSecurity is the tool the installer defines and removes the presence right
	// with, and reads the broker's root from the System keychain with.
	macSecurity = "/usr/bin/security"
	// macSandboxSocket is the socket the sandbox helper's job owns.
	macSandboxSocket = "/var/run/dev.keylatch.sandbox.sock"
	// macBrokerGIDToken stands for the broker account's group in the sandbox
	// helper's property list, where the socket's group has to be a number.
	macBrokerGIDToken = "@BROKER_GID@"
	macLibexec        = "usr/local/libexec/keylatch"
	macBinDir         = "usr/local/bin"
	macStateDir       = "var/db/keylatch"
	// macBrokerLog is the broker's log. launchd opens it as the broker's account,
	// so that account owns the file; it is in /var/log, which only root can write,
	// so the account can write its log but cannot put a link or another file in
	// its place, and the root installer never meets a name the account made. The
	// installer makes the file itself.
	macBrokerLog  = "var/log/keylatch-broker.log"
	macFirstSvcID = 300
	macLastSvcID  = 399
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
	// Self returns the path of the running keylatch. When it is not already the
	// system copy, Install copies it and the keylatchd beside it into the system
	// location. Nil copies nothing.
	Self func() (string, error)
	// SystemOwnFile and SystemOwnDir give a copied program and its directory to
	// root (mode 0755); nil is the real thing, and tests run unprivileged.
	SystemOwnFile func(f *os.File, mode os.FileMode) error
	SystemOwnDir  func(path string) error
	// Closed fails unless path, and every directory above it up to the root, belong
	// to root and are closed to other writers; for a path that is yet to be made,
	// the nearest directory that exists. Nil is the real check on a real root and no
	// check on a test root.
	Closed func(path string) error

	copyWrite func(f *os.File, data []byte) error
	// uidOK says whether a file under the state directory has the owner the
	// installer expects (root, or the broker's account); nil accepts any.
	uidOK func(uid uint32) bool
	// logOwners says whether the broker's log may keep the owner it has; nil is
	// root or the broker's account on a real root and any owner on a test root.
	logOwners func(uid uint32) bool
	// ownLog gives the open log to the broker's account; nil is the real thing on
	// a real root and nothing on a test root.
	ownLog func(f *os.File) error
}

func (in *MacInstaller) path(rel string) string { return filepath.Join(in.Root, rel) }

// Install runs the installation. It is safe to run again. Presence needs no
// helper in the user's session: it defines the dev.keylatch.presence right and
// loads the root helper that evaluates it.
func (in *MacInstaller) Install(ctx context.Context) (res InstallResult, err error) {
	if in.Euid() != 0 {
		return res, ErrNotRoot
	}
	run := func(name string, args ...string) ([]byte, error) {
		res.Commands = append(res.Commands, strings.Join(append([]string{name}, args...), " "))
		return in.Run.Run(ctx, nil, name, args...)
	}
	// A broker that was stopped for the install is started again if the install
	// fails, or the failure says plainly that it is stopped.
	var stopped bool
	step := "checking the programs"
	defer func() {
		if stopped && err != nil {
			err = in.startAgain(ctx, step, err)
		}
	}()
	if err := in.installPrograms(ctx); err != nil {
		return res, err
	}
	daemon := in.path(macLibexec + "/keylatchd")
	if info, err := os.Stat(daemon); err != nil || info.IsDir() {
		return res, fmt.Errorf("the keylatchd binary is not at /%s: install the Keylatch package first", macLibexec)
	}
	// The root sandbox helper runs this program: it, and the directories on the
	// way to it, must be root's and closed to writers. Tests run on a root of
	// their own, unprivileged.
	// This covers every way the programs got there: copied now, already the system
	// copy, or installed by a package. keylatchd runs as the broker and keylatch as
	// root, and neither may be a file, or sit below a directory, another account
	// can change.
	for _, name := range []string{"keylatchd", "keylatch"} {
		if err := in.closed(in.path(macLibexec + "/" + name)); err != nil {
			return res, fmt.Errorf("/%s/%s can be changed by an account other than root, so the broker is not installed: %w", macLibexec, name, err)
		}
	}
	state := in.path(macStateDir)
	// The broker's account owns the state directory, so it can change it under the
	// installer while the broker runs. The running broker is stopped first, and
	// nothing below follows a link or takes a file with another name: one found now
	// stops the install.
	_, printErr := in.Run.Run(ctx, nil, macLaunchctl, "print", "system/"+MacBrokerLabel)
	running, ferr := jobLoaded(printErr)
	if ferr != nil {
		return res, fmt.Errorf("ask launchd whether the broker is running: %w", ferr)
	}
	if running {
		step = "stopping the running broker"
		if _, err := run(macLaunchctl, "bootout", "system/"+MacBrokerLabel); err != nil {
			return res, fmt.Errorf("stop the running broker before its state is changed: %w", err)
		}
		stopped = true
		if err := waitUnloaded(ctx, in.Run, []string{MacBrokerLabel}); err != nil {
			return res, fmt.Errorf("stop the running broker before its state is changed: %w", err)
		}
	}
	step = "making the broker's account and state"
	if err := in.refuseLinks(state); err != nil {
		return res, err
	}
	if err := in.ensureAccount(ctx, run); err != nil {
		return res, err
	}
	in.uidOK = in.accountOwners(ctx)
	if err := os.MkdirAll(state, 0o755); err != nil { //nolint:gosec // G301: the state directory's own entries are private
		return res, err
	}
	if err := in.ownPath(state, true); err != nil {
		return res, err
	}
	if err := in.leaveOldRunDir(state); err != nil {
		return res, err
	}
	if err := in.ensureBrokerLog(ctx); err != nil {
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
	step = "writing the property lists"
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
	step = "defining the presence right"
	if err := in.defineRight(ctx, &res); err != nil {
		return res, err
	}
	step = "loading the helpers"
	if err := in.loadAuthzHelper(run); err != nil {
		return res, err
	}
	if err := in.loadSandboxHelper(run, slices.Contains(res.Written, macSandboxPlist)); err != nil {
		return res, err
	}
	step = "loading the broker"
	if err := in.loadBroker(run, slices.Contains(res.Written, macDaemonPlist)); err != nil {
		return res, err
	}
	stopped = false
	if _, err := run(macLaunchctl, "enable", "system/"+MacBrokerLabel); err != nil {
		return res, fmt.Errorf("enable the LaunchDaemon: %w", err)
	}
	return res, nil
}

// leaveOldRunDir removes an earlier install's layout: its socket directory
// belonged to the broker's account, which could replace the socket in it. The
// directory is removed, and so is a log left in the state directory, which the
// broker's account could have swapped for a link or for a name of a file that is
// not its own; a link is removed itself and never followed, and nothing is moved
// out of the old directory.
func (in *MacInstaller) leaveOldRunDir(state string) error {
	if err := os.RemoveAll(filepath.Join(state, "run")); err != nil {
		return fmt.Errorf("remove %s: %w", filepath.Join(state, "run"), err)
	}
	oldLog := filepath.Join(state, "broker.log")
	info, err := os.Lstat(oldLog)
	if err != nil {
		return nil
	}
	if info.IsDir() {
		return fmt.Errorf("%s is a directory: remove it, then run the install again", oldLog)
	}
	if err := os.Remove(oldLog); err != nil {
		return fmt.Errorf("remove %s: %w", oldLog, err)
	}
	return nil
}

// accountOwners is the owners the installer accepts for what it finds in the
// state directory: root, and the broker's account. A test root accepts any.
func (in *MacInstaller) accountOwners(ctx context.Context) func(uint32) bool {
	if in.Root != "/" {
		return nil
	}
	uid, ok := macNumber(ctx, in.Run, "/Users/"+MacAccount, "UniqueID")
	return func(u uint32) bool { return u == 0 || (ok && u == uid) }
}

// ensureBrokerLog makes the log launchd opens for the broker's output, as the
// broker's account: a regular file with one name, owned by that account at mode
// 0600, in /var/log, which is root's, so the account cannot replace it. A file
// another account owns is made again; a name that holds anything else is refused.
func (in *MacInstaller) ensureBrokerLog(ctx context.Context) error {
	keep, own := in.logOwners, in.ownLog
	if in.Root == "/" {
		if keep == nil {
			keep = in.uidOK
		}
		if own == nil {
			uid, uok := macNumber(ctx, in.Run, "/Users/"+MacAccount, "UniqueID")
			gid, gok := macNumber(ctx, in.Run, "/Users/"+MacAccount, "PrimaryGroupID")
			if !uok || !gok {
				return fmt.Errorf("the broker's log /%s: read the ids of %s", macBrokerLog, MacAccount)
			}
			// Chown takes an int, which holds any id up to MaxInt32 on every
			// platform; the broker's account is never given a larger one.
			if uid > math.MaxInt32 || gid > math.MaxInt32 {
				return fmt.Errorf("the broker's log /%s: the ids %d:%d of %s are out of range", macBrokerLog, uid, gid, MacAccount)
			}
			u, g := int(uid), int(gid)
			own = func(f *os.File) error { return f.Chown(u, g) }
		}
	}
	if err := os.MkdirAll(filepath.Dir(in.path(macBrokerLog)), 0o755); err != nil { //nolint:gosec // G301: /var/log
		return err
	}
	if err := ensureAccountLog(in.path(macBrokerLog), keep, own); err != nil {
		return fmt.Errorf("the broker's log /%s: %w", macBrokerLog, err)
	}
	return nil
}

// loadBroker registers the daemon's launchd job or restarts it. A job loaded from
// a property list that has since changed is loaded again, because launchd keeps
// the sockets it read.
func (in *MacInstaller) loadBroker(run func(string, ...string) ([]byte, error), rewritten bool) error {
	_, perr := run(macLaunchctl, "print", "system/"+MacBrokerLabel)
	loaded, err := jobLoaded(perr)
	if err != nil {
		return fmt.Errorf("ask launchd about the LaunchDaemon: %w", err)
	}
	switch {
	case !loaded:
	case rewritten:
		if _, err := run(macLaunchctl, "bootout", "system/"+MacBrokerLabel); err != nil {
			return fmt.Errorf("unload the LaunchDaemon: %w", err)
		}
	default:
		if _, err := run(macLaunchctl, "kickstart", "-k", "system/"+MacBrokerLabel); err != nil {
			return fmt.Errorf("restart the LaunchDaemon: %w", err)
		}
		return nil
	}
	if _, err := run(macLaunchctl, "bootstrap", "system", in.path(macDaemonPlist)); err != nil {
		return fmt.Errorf("load the LaunchDaemon: %w", err)
	}
	return nil
}

// ensureAccount creates the _keylatch group and user unless they exist. Service
// accounts live below 500; the first free id in 300..399 is used for both.
func (in *MacInstaller) ensureAccount(ctx context.Context, run func(string, ...string) ([]byte, error)) error {
	if _, err := run(macDscl, ".", "-read", "/Users/"+MacAccount, "UniqueID"); err == nil {
		return nil
	}
	list, err := run(macDscl, ".", "-list", "/Users", "UniqueID")
	if err != nil {
		return fmt.Errorf("list accounts: %w", err)
	}
	groups, err := run(macDscl, ".", "-list", "/Groups", "PrimaryGroupID")
	if err != nil {
		return fmt.Errorf("list groups: %w", err)
	}
	id, err := freeServiceID(string(list), string(groups))
	if err != nil {
		return err
	}
	sid := strconv.FormatUint(uint64(id), 10)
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
		if _, err := run(macDscl, c...); err != nil {
			return fmt.Errorf("create the %s account: %w", MacAccount, err)
		}
	}
	return nil
}

// brokerGID reads the number of the _keylatch group, which owns the sandbox
// helper's socket.
func (in *MacInstaller) brokerGID(run func(string, ...string) ([]byte, error)) (string, error) {
	out, err := run(macDscl, ".", "-read", "/Groups/"+MacAccount, "PrimaryGroupID")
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
func freeServiceID(users, groups string) (uint32, error) {
	taken := map[uint32]bool{}
	for _, listing := range []string{users, groups} {
		for _, line := range strings.Split(listing, "\n") {
			f := strings.Fields(line)
			if len(f) < 2 {
				continue
			}
			if n, err := strconv.ParseUint(f[len(f)-1], 10, 32); err == nil {
				taken[uint32(n)] = true
			}
		}
	}
	for id := uint32(macFirstSvcID); id <= macLastSvcID; id++ {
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
	if _, err := run(macSecurity, "find-generic-password", "-s", macKeychainRootService, "-a", keys.CredentialName, macSystemKeychain); err != nil {
		return nil
	}
	out, err := run(macSecurity, "find-generic-password", "-w", "-s", macKeychainRootService, "-a", keys.CredentialName, macSystemKeychain)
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
	if err := createNoFollow(file, root, 0o400); err != nil {
		return fmt.Errorf("write the device root file: %w", err)
	}
	if err := in.ownPath(dir, true); err != nil {
		return err
	}
	if err := in.ownPath(file, false); err != nil {
		return err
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
	if err := in.refuseLinks(in.path(macStateDir)); err != nil {
		return err
	}
	if err := chmodChecked(dir, 0o700, true, in.uidOK); err != nil {
		return fmt.Errorf("set the mode of %s: %w", dir, err)
	}
	if err := in.ownPath(dir, true); err != nil {
		return err
	}
	info, err := os.Lstat(file)
	if err != nil {
		return nil
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("%s is not a regular file", file)
	}
	if err := chmodChecked(file, 0o400, false, in.uidOK); err != nil {
		return fmt.Errorf("set the mode of %s: %w", file, err)
	}
	return in.ownPath(file, false)
}

// defineRight writes the presence right into authorizationdb, replacing a
// right of the same name that drifted.
func (in *MacInstaller) defineRight(ctx context.Context, res *InstallResult) error {
	_, readErr := in.Run.Run(ctx, nil, macSecurity, "authorizationdb", "read", MacPresenceRight)
	res.Commands = append(res.Commands, "security authorizationdb write "+MacPresenceRight)
	if _, err := in.Run.Run(ctx, []byte(macright.Plist), macSecurity, "authorizationdb", "write", MacPresenceRight); err != nil {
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
	_, perr := run(macLaunchctl, "print", "system/"+MacAuthzLabel)
	loaded, err := jobLoaded(perr)
	if err != nil {
		return fmt.Errorf("ask launchd about the presence helper: %w", err)
	}
	if loaded {
		return nil
	}
	if _, err := run(macLaunchctl, "bootstrap", "system", in.path(macAuthzPlist)); err != nil {
		return fmt.Errorf("load the presence helper: %w", err)
	}
	return nil
}

// loadSandboxHelper registers the sandbox helper's launchd job, which owns the
// socket and starts the helper when the broker connects. A job that is loaded
// from a property list that has since changed is loaded again, because launchd
// keeps the socket's owner and mode it read.
func (in *MacInstaller) loadSandboxHelper(run func(string, ...string) ([]byte, error), rewritten bool) error {
	_, perr := run(macLaunchctl, "print", "system/"+MacSandboxLabel)
	loaded, err := jobLoaded(perr)
	if err != nil {
		return fmt.Errorf("ask launchd about the sandbox helper: %w", err)
	}
	if loaded && !rewritten {
		return nil
	}
	if loaded {
		if _, err := run(macLaunchctl, "bootout", "system/"+MacSandboxLabel); err != nil {
			return fmt.Errorf("unload the sandbox helper: %w", err)
		}
	}
	if _, err := run(macLaunchctl, "bootstrap", "system", in.path(macSandboxPlist)); err != nil {
		return fmt.Errorf("load the sandbox helper: %w", err)
	}
	return nil
}

// refuseLinks fails when the state directory, or an entry of it the installer
// changes, is a symbolic link. The broker's account owns that directory, so a
// link there would make the installer, which runs as root, change what the link
// names.
func (in *MacInstaller) refuseLinks(state string) error {
	for _, p := range []string{
		state,
		filepath.Join(state, "keys"),
		in.rootFile(state),
	} {
		if info, err := os.Lstat(p); err == nil && info.Mode()&fs.ModeSymlink != 0 {
			return fmt.Errorf("%s is a symbolic link: the installer does not follow links inside the broker's state; remove it, then run the install again", p)
		}
	}
	return nil
}

// ownPath hands path to the broker's account. The entry is looked at through a
// descriptor opened without following a link: a directory, or a regular file
// that has no other name, and one of the owners expected. Anything else (a link,
// a pipe, a second hard link to a file of root's) is refused.
func (in *MacInstaller) ownPath(path string, dir bool) error {
	if in.Own == nil {
		return nil
	}
	if err := checkEntry(path, dir, in.uidOK); err != nil {
		return fmt.Errorf("%s is not given to %s: %w", path, MacAccount, err)
	}
	if err := in.Own(path); err != nil {
		return fmt.Errorf("give %s to %s: %w", path, MacAccount, err)
	}
	return nil
}

// errLaunchdNotLoaded is what a runner reports for a job launchd does not have;
// the real launchctl exits with 113 for it.
var errLaunchdNotLoaded = errors.New("could not find service")

// launchdNotLoadedExit is launchctl print's exit status for a job that is not loaded.
const launchdNotLoadedExit = 113

// jobLoaded reads the result of `launchctl print` for a job: loaded when it
// succeeded, not loaded when launchd says it does not have the job, and an error
// for any other failure, which says nothing about the job.
func jobLoaded(err error) (bool, error) {
	var exit *exec.ExitError
	switch {
	case err == nil:
		return true, nil
	case errors.Is(err, errLaunchdNotLoaded), errors.As(err, &exit) && exit.ExitCode() == launchdNotLoadedExit:
		return false, nil
	}
	return false, err
}

// startAgain is what a failed install does when it had stopped the broker: it
// loads the broker's job again if its property list is intact, and returns the
// failure with what became of the broker.
func (in *MacInstaller) startAgain(ctx context.Context, step string, cause error) error {
	plist := in.path(macDaemonPlist)
	if body, err := os.ReadFile(plist); err == nil { //nolint:gosec // G304: a path under the installer's root
		if args, perr := macPlistProgram(body); perr == nil && len(args) > 0 {
			_, berr := in.Run.Run(ctx, nil, macLaunchctl, "bootstrap", "system", plist)
			if berr == nil {
				return fmt.Errorf("the install failed while %s, and the broker, which it had stopped, is running again: %w", step, cause)
			}
			return fmt.Errorf("the broker is stopped: the install failed while %s (%w), and loading the broker again failed too (%w); fix the problem and run 'keylatch setup broker' again", step, cause, berr)
		}
	}
	return fmt.Errorf("the broker is stopped: the install failed while %s (%w), and its property list is missing or unreadable, so it was not loaded again; fix the problem and run 'keylatch setup broker' again", step, cause)
}
