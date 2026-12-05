package brokerd

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
)

// ErrNotRoot means the installer was not run with root privileges.
var ErrNotRoot = errors.New("broker install changes system files and needs root: run 'sudo keylatch setup broker'")

// Runner runs a host command with optional standard input.
type Runner interface {
	Run(ctx context.Context, stdin []byte, name string, args ...string) ([]byte, error)
}

// ExecRunner runs commands on the host.
type ExecRunner struct{}

// Run implements Runner.
func (ExecRunner) Run(ctx context.Context, stdin []byte, name string, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, name, args...) //nolint:gosec // G204: the installer's own fixed command names
	if stdin != nil {
		cmd.Stdin = bytes.NewReader(stdin)
	}
	out, err := cmd.CombinedOutput()
	if err != nil {
		return out, fmt.Errorf("%s: %w: %s", name, err, strings.TrimSpace(string(out)))
	}
	return out, nil
}

// unit and file locations, relative to the host root.
const (
	sysusersDest = "usr/lib/sysusers.d/keylatch.conf"
	polkitDest   = "usr/share/polkit-1/actions/dev.keylatch.policy"
	credDest     = "etc/keylatch/root.cred" //nolint:gosec // G101: a file path, not a credential
	unitDir      = "etc/systemd/system"
	packagedDir  = "usr/lib/systemd/system"
	rootCredLen  = 32
)

// Installer puts the broker on a host: the system user, the units, the polkit
// policy and the sealed device root, then starts the socket. It never replaces
// an existing root credential, which would orphan every key wrapped under it.
type Installer struct {
	// Root is the filesystem root; "/" on a real host.
	Root string
	// Files holds the packaged files (linuxpkg.Files).
	Files fs.FS
	Run   Runner
	// Euid is the effective user id; os.Geteuid in production.
	Euid func() int
	// Rand supplies the device root; crypto/rand in production.
	Rand io.Reader
	Out  io.Writer
}

// InstallResult lists what Install did.
type InstallResult struct {
	Written     []string `json:"written"`
	Kept        []string `json:"kept"`
	RootCreated bool     `json:"root_credential_created"`
	Commands    []string `json:"commands"`
}

func (in *Installer) path(rel string) string { return filepath.Join(in.Root, rel) }

// Install runs the installation. It is safe to run again.
func (in *Installer) Install(ctx context.Context) (InstallResult, error) {
	var res InstallResult
	// A host without systemd is told so before it is asked for root: sudo
	// would not help, and the in-user fallback is what it has.
	if err := LinuxPlatform(in.Root); err != nil {
		return res, err
	}
	if in.Euid() != 0 {
		return res, ErrNotRoot
	}
	rd := in.Rand
	if rd == nil {
		rd = rand.Reader
	}
	run := func(stdin []byte, name string, args ...string) error {
		res.Commands = append(res.Commands, strings.Join(append([]string{name}, args...), " "))
		_, err := in.Run.Run(ctx, stdin, name, args...)
		return err
	}
	put := func(src, dest string) error {
		body, err := fs.ReadFile(in.Files, src)
		if err != nil {
			return err
		}
		return in.write(&res, dest, body, 0o644)
	}

	if err := put("sysusers.d/keylatch.conf", sysusersDest); err != nil {
		return res, err
	}
	for _, unit := range []string{"keylatchd.service", "keylatchd.socket", "keylatch-sandbox.service", "keylatch-sandbox.socket"} {
		// A package owns its units; the installer only supplies them for a
		// tarball install.
		if _, err := os.Stat(in.path(filepath.Join(packagedDir, unit))); err == nil {
			res.Kept = append(res.Kept, filepath.Join(packagedDir, unit))
			continue
		}
		if err := put("systemd/"+unit, filepath.Join(unitDir, unit)); err != nil {
			return res, err
		}
	}
	if err := put("polkit/dev.keylatch.policy", polkitDest); err != nil {
		return res, err
	}
	if err := run(nil, in.tool("systemd-sysusers"), in.path(sysusersDest)); err != nil {
		return res, fmt.Errorf("create the keylatch system user: %w", err)
	}
	if err := in.sealRoot(&res, rd, run); err != nil {
		return res, err
	}
	for _, c := range [][]string{{in.tool("systemctl"), "daemon-reload"}, {in.tool("systemctl"), "enable", "--now", "keylatchd.socket", "keylatch-sandbox.socket"}} {
		if err := run(nil, c[0], c[1:]...); err != nil {
			return res, fmt.Errorf("start the broker and sandbox helper sockets: %w", err)
		}
	}
	return res, nil
}

// toolDirs are where the host's own programs are: systemd's tools are in one of
// them, by the distribution, and the installer runs them as root by that path,
// never by a name the caller's PATH would resolve.
var toolDirs = []string{"/usr/bin", "/bin", "/usr/sbin", "/sbin"}

// tool is the absolute path of a system program: the first directory of toolDirs
// that holds it under the installer's root, or the first directory when none does.
func (in *Installer) tool(name string) string {
	for _, d := range toolDirs {
		if _, err := os.Stat(in.path(filepath.Join(d, name))); err == nil {
			return d + "/" + name
		}
	}
	return toolDirs[0] + "/" + name
}

// sealRoot creates the device root credential unless one exists. The root is
// 32 random bytes sealed by systemd-creds with --with-key=auto: the TPM2 and
// the host key when a TPM exists, the host key alone otherwise.
func (in *Installer) sealRoot(res *InstallResult, rd io.Reader, run func([]byte, string, ...string) error) error {
	dest := in.path(credDest)
	if _, err := os.Stat(dest); err == nil {
		res.Kept = append(res.Kept, credDest)
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(dest), 0o755); err != nil { //nolint:gosec // G301: /etc/keylatch holds only the sealed credential
		return err
	}
	secret := make([]byte, rootCredLen)
	defer clear(secret)
	if _, err := io.ReadFull(rd, secret); err != nil {
		return fmt.Errorf("generate the device root: %w", err)
	}
	if err := run(secret, in.tool("systemd-creds"), "encrypt", "--with-key=auto", "--name=keylatch-root", "-", dest); err != nil {
		_ = os.Remove(dest)
		return fmt.Errorf("seal the device root with systemd-creds: %w", err)
	}
	if err := os.Chmod(dest, 0o600); err != nil {
		return err
	}
	res.Written = append(res.Written, credDest)
	res.RootCreated = true
	return nil
}

// write installs body at dest under the root unless identical content is there.
func (in *Installer) write(res *InstallResult, dest string, body []byte, mode os.FileMode) error {
	full := in.path(dest)
	if cur, err := os.ReadFile(full); err == nil && bytes.Equal(cur, body) { //nolint:gosec // G304: a path under the installer's root
		res.Kept = append(res.Kept, dest)
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil { //nolint:gosec // G301: system directories
		return err
	}
	if err := os.WriteFile(full, body, mode); err != nil { //nolint:gosec // G306: unit and policy files are world-readable by design
		return err
	}
	res.Written = append(res.Written, dest)
	return nil
}

// ErrPurgeNotPrivileged means a purge was not run as root, or as an
// administrator on Windows.
var ErrPurgeNotPrivileged = errors.New("purging the broker removes system accounts, services and files and needs root, or an administrator on Windows")

// ErrLeftovers means a purge did its steps and its own scan still found
// something of the broker on the host.
var ErrLeftovers = errors.New("the broker left items behind")

// Leftover is something the broker's install put on the host that is still
// there: a service, an account, state, a socket directory, a helper, a policy
// file, a property list, a service-manager entry or an AppContainer profile.
type Leftover struct {
	Kind string `json:"kind"`
	Name string `json:"name"`
}

// String is the leftover as a person reads it.
func (l Leftover) String() string { return l.Kind + " " + l.Name }

// What a purge did with one item.
const (
	PurgeRemoved = "removed"
	PurgeMissing = "missing"
	// PurgeKept is an item that is not the installer's to remove: a unit file a
	// package owns, which the package manager removes.
	PurgeKept   = "kept"
	PurgeFailed = "failed"
)

// PurgeItem is one thing a purge looked for and what became of it.
type PurgeItem struct {
	Kind   string `json:"kind"`
	Name   string `json:"name"`
	Status string `json:"status"`
	Detail string `json:"detail,omitempty"`
}

// PurgeResult is every item a purge handled and what a scan found afterwards.
type PurgeResult struct {
	Items     []PurgeItem `json:"items"`
	Leftovers []Leftover  `json:"leftovers"`
}

// purger records the items of a purge as they are handled, and prints each.
type purger struct {
	out io.Writer
	res PurgeResult
	// rootKeyKept is set when the Windows device root key was left for a manual step.
	rootKeyKept bool
}

func (p *purger) record(kind, name, status, detail string, err error) {
	if err != nil {
		status, detail = PurgeFailed, err.Error()
	}
	p.res.Items = append(p.res.Items, PurgeItem{Kind: kind, Name: name, Status: status, Detail: detail})
	if p.out == nil {
		return
	}
	line := fmt.Sprintf("%-8s %s %s", status, kind, name)
	if detail != "" {
		line += ": " + detail
	}
	fmt.Fprintln(p.out, line)
}

// remove deletes the file or directory tree at full; shown is the name printed.
func (p *purger) remove(kind, full, shown string) {
	if _, err := os.Lstat(full); errors.Is(err, fs.ErrNotExist) {
		p.record(kind, shown, PurgeMissing, "", nil)
		return
	} else if err != nil {
		p.record(kind, shown, "", "", err)
		return
	}
	p.record(kind, shown, PurgeRemoved, "", os.RemoveAll(full))
}

// finish ends a purge with the scan's answer: it fails when an item failed or
// the scan found anything.
func (p *purger) finish(left []Leftover, scanErr error) (PurgeResult, error) {
	p.res.Leftovers = left
	var errs []error
	for _, it := range p.res.Items {
		if it.Status == PurgeFailed {
			errs = append(errs, fmt.Errorf("%s %s: %s", it.Kind, it.Name, it.Detail))
		}
	}
	if scanErr != nil {
		errs = append(errs, fmt.Errorf("scan for leftovers: %w", scanErr))
	}
	if len(left) > 0 {
		names := make([]string, len(left))
		for i, l := range left {
			names[i] = l.String()
		}
		errs = append(errs, fmt.Errorf("%w: %s", ErrLeftovers, strings.Join(names, "; ")))
	}
	return p.res, errors.Join(errs...)
}

// linuxUnits are the units the installer registers: the broker's and the
// sandbox helper's, each a socket and the service it starts. Sockets come first
// so that stopping them does not leave a connection to start a service again.
var linuxUnits = []struct{ name, kind string }{
	{"keylatchd.socket", "service"},
	{"keylatchd.service", "service"},
	{"keylatch-sandbox.socket", "sandbox helper"},
	{"keylatch-sandbox.service", "sandbox helper"},
}

const linuxAccount = "keylatch"

var (
	linuxStateDirs = []string{"var/lib/keylatch", "etc/keylatch"}
	linuxRunDirs   = []string{"run/keylatch", "run/keylatch-sandbox"}
	linuxWantsDirs = []string{"sockets.target.wants", "multi-user.target.wants"}
)

func present(path string) bool {
	_, err := os.Lstat(path)
	return err == nil
}

// Leftovers lists what of the broker is still on the host: units, running
// services, the system account, state, socket directories and the policy files.
// Unit files a package owns are not listed: the package manager removes them.
func (in *Installer) Leftovers(ctx context.Context) ([]Leftover, error) {
	var out []Leftover
	for _, u := range linuxUnits {
		file := filepath.Join(unitDir, u.name)
		if present(in.path(file)) {
			out = append(out, Leftover{u.kind, "/" + file})
		}
		for _, w := range linuxWantsDirs {
			if link := filepath.Join(unitDir, w, u.name); present(in.path(link)) {
				out = append(out, Leftover{u.kind, "/" + link})
			}
		}
		// is-active exits non-zero for a unit that is not running, and says which
		// state it is in either way.
		state, _ := in.Run.Run(ctx, nil, in.tool("systemctl"), "is-active", u.name)
		switch strings.TrimSpace(string(state)) {
		case "active", "activating", "reloading", "deactivating":
			out = append(out, Leftover{u.kind, u.name + " (" + strings.TrimSpace(string(state)) + ")"})
		}
	}
	for _, f := range linuxSystemFiles {
		if present(in.path(f.rel)) && !in.packageOwns(ctx, f.rel) {
			out = append(out, Leftover{f.kind, "/" + f.rel})
		}
	}
	for _, d := range linuxStateDirs {
		if present(in.path(d)) {
			out = append(out, Leftover{"state", "/" + d})
		}
	}
	for _, d := range linuxRunDirs {
		if present(in.path(d)) {
			out = append(out, Leftover{"socket directory", "/" + d})
		}
	}
	for _, a := range in.accounts(ctx) {
		if a.present && a.ours {
			out = append(out, Leftover{a.kind, linuxAccount})
		}
	}
	return out, nil
}

// linuxSystemFiles are files the installer writes that a package may own too.
var linuxSystemFiles = []struct{ kind, rel string }{{"polkit policy", polkitDest}, {"sysusers entry", sysusersDest}}

// packageOwns reports whether dpkg or rpm owns the file: the deb and rpm ship the
// sysusers entry and the polkit policy, and the package manager removes them.
func (in *Installer) packageOwns(ctx context.Context, rel string) bool {
	_, dpkg := in.Run.Run(ctx, nil, in.tool("dpkg"), "-S", "/"+rel)
	if dpkg == nil {
		return true
	}
	_, rpm := in.Run.Run(ctx, nil, in.tool("rpm"), "-qf", "/"+rel)
	return rpm == nil
}

// account is the keylatch user or group as the host has it, and whether it is the
// one the install made: a system id, and for the user a description or a sysusers
// entry that only the install writes. An account that fails the check belongs to
// someone else and is never deleted.
type account struct {
	kind, db, del string
	present, ours bool
	reason        string
}

func (in *Installer) accounts(ctx context.Context) []account {
	out := []account{{kind: "account", db: "passwd", del: "userdel"}, {kind: "group", db: "group", del: "groupdel"}}
	for i := range out {
		a := &out[i]
		line, err := in.Run.Run(ctx, nil, in.tool("getent"), a.db, linuxAccount)
		if err != nil {
			continue
		}
		a.present = true
		f := strings.Split(strings.TrimSpace(string(line)), ":")
		idField, minFields := 2, 3
		if a.db == "passwd" {
			minFields = 5
		}
		id := -1
		if len(f) >= minFields {
			id, _ = strconv.Atoi(f[idField])
		}
		switch {
		case id < 0 || id >= linuxMinUserID:
			a.reason = "it is not a system account"
		case a.db == "passwd" && !strings.Contains(f[4], "Keylatch broker") && !present(in.path(sysusersDest)):
			a.reason = "nothing marks it as the one the install made"
		case a.db == "group" && len(f) > 3 && f[3] != "":
			a.reason = "the group has members"
		default:
			a.ours = true
		}
	}
	if out[0].present && !out[0].ours && out[1].ours {
		out[1].ours, out[1].reason = false, "the account of that name is not the install's"
	}
	return out
}

// linuxMinUserID is the first id of an ordinary account; system accounts are below.
const linuxMinUserID = 1000

// Purge removes everything Install put on the host and everything the broker
// made: the services and the sandbox helper, the unit files the installer wrote,
// the polkit policy, the sealed device root and state, the socket directories
// and the keylatch account. Packaged unit files are left to the package manager.
// It ends with Leftovers and fails when anything is still there. Run again after
// a failure it finishes the job: an item already gone is reported as missing.
func (in *Installer) Purge(ctx context.Context) (PurgeResult, error) {
	if in.Euid() != 0 {
		return PurgeResult{}, ErrPurgeNotPrivileged
	}
	p := &purger{out: in.Out}
	systemctl := in.tool("systemctl")
	accounts := in.accounts(ctx)
	for _, u := range linuxUnits {
		local := in.path(filepath.Join(unitDir, u.name))
		packaged := present(in.path(filepath.Join(packagedDir, u.name)))
		if !present(local) && !packaged {
			p.record(u.kind, u.name, PurgeMissing, "", nil)
			continue
		}
		if _, err := in.Run.Run(ctx, nil, systemctl, "disable", "--now", u.name); err != nil {
			p.record(u.kind, u.name, "", "", err)
			continue
		}
		switch {
		case present(local):
			p.record(u.kind, u.name, PurgeRemoved, "stopped, disabled and its unit file removed", os.Remove(local))
		default:
			p.record(u.kind, u.name, PurgeKept, "stopped and disabled; its unit file belongs to the package", nil)
		}
	}
	// Disabling removes a unit's enablement links; one left from an earlier,
	// partly finished purge would keep the unit's name in the target's wants.
	for _, u := range linuxUnits {
		for _, w := range linuxWantsDirs {
			_ = os.Remove(in.path(filepath.Join(unitDir, w, u.name)))
		}
	}
	if _, err := in.Run.Run(ctx, nil, systemctl, "daemon-reload"); err != nil {
		p.record("service", "systemd's unit list", "", "", err)
	}
	_, _ = in.Run.Run(ctx, nil, systemctl, "reset-failed", "keylatchd.service", "keylatch-sandbox.service")
	for _, f := range linuxSystemFiles {
		if present(in.path(f.rel)) && in.packageOwns(ctx, f.rel) {
			p.record(f.kind, "/"+f.rel, PurgeKept, "owned by a package: the package manager removes it", nil)
			continue
		}
		p.remove(f.kind, in.path(f.rel), "/"+f.rel)
	}
	for _, d := range linuxStateDirs {
		p.remove("state", in.path(d), "/"+d)
	}
	for _, d := range linuxRunDirs {
		p.remove("socket directory", in.path(d), "/"+d)
	}
	// The sysusers entry is a marker of the install: the accounts are read before it goes.
	for _, a := range accounts {
		if a.present && a.db == "group" {
			// userdel takes the user's own group with it.
			_, err := in.Run.Run(ctx, nil, in.tool("getent"), a.db, linuxAccount)
			a.present = err == nil
		}
		switch {
		case !a.present:
			p.record(a.kind, linuxAccount, PurgeMissing, "", nil)
		case !a.ours:
			p.record(a.kind, linuxAccount, PurgeKept, "not removed: "+a.reason, nil)
		default:
			_, err := in.Run.Run(ctx, nil, in.tool(a.del), linuxAccount)
			p.record(a.kind, linuxAccount, PurgeRemoved, "", err)
		}
	}
	return p.finish(in.Leftovers(ctx))
}

// Installed reports whether a broker service is set up on this host: a unit file
// the installer wrote, a unit enabled in a target, or a unit that is running.
// Nothing else is asked, so a host tool that fails does not hide a broker.
func (in *Installer) Installed(ctx context.Context) (bool, error) {
	for _, u := range linuxUnits {
		if present(in.path(filepath.Join(unitDir, u.name))) {
			return true, nil
		}
		for _, w := range linuxWantsDirs {
			if present(in.path(filepath.Join(unitDir, w, u.name))) {
				return true, nil
			}
		}
		state, _ := in.Run.Run(ctx, nil, in.tool("systemctl"), "is-active", u.name)
		if strings.TrimSpace(string(state)) == "active" {
			return true, nil
		}
	}
	return false, nil
}

// DaemonPath is the program the broker's service runs, read from the ExecStart
// of its unit: the file the service manager starts, whatever this CLI is.
func (in *Installer) DaemonPath(context.Context) (string, error) {
	for _, dir := range []string{unitDir, packagedDir} {
		body, err := os.ReadFile(in.path(filepath.Join(dir, "keylatchd.service"))) //nolint:gosec // G304: a path under the installer's root
		if err != nil {
			continue
		}
		for _, line := range strings.Split(string(body), "\n") {
			if v, ok := strings.CutPrefix(strings.TrimSpace(line), "ExecStart="); ok {
				if f := strings.Fields(strings.TrimLeft(v, "@-+!:")); len(f) > 0 {
					return f[0], nil
				}
			}
		}
	}
	return "", errors.New("keylatchd.service has no ExecStart to read")
}
