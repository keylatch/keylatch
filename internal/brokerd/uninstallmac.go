package brokerd

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/keylatch/keylatch/internal/brokerd/keys"
)

// How the macOS uninstall runs: each step is a program by its absolute path, so
// the caller's PATH decides nothing for a command that runs as root, or Go code.
// No step runs a shell.

// MacStep is one step of removing the broker.
type MacStep struct {
	// Argv is the program, by absolute path, and its arguments. It is empty for a
	// step that is Go code.
	Argv []string
	// Do is the step when it is Go code.
	Do func(ctx context.Context, run Runner, out io.Writer) error
	// What says what a step that is Go code does.
	What string
	// Tolerant marks a step whose failure does not stop the uninstall: the job it
	// unloads may not be loaded, the right it removes may not be defined.
	Tolerant bool
}

// Describe is what the step is, as a person reads it: the command, quoted so that
// it can be pasted, or what the Go code does.
func (s MacStep) Describe() string {
	if len(s.Argv) == 0 {
		return s.What
	}
	quoted := make([]string, len(s.Argv))
	for i, a := range s.Argv {
		quoted[i] = shellQuote(a)
	}
	return strings.Join(quoted, " ")
}

var safeWord = regexp.MustCompile(`^[A-Za-z0-9_@%+=:,./-]+$`)

func shellQuote(a string) string {
	if safeWord.MatchString(a) {
		return a
	}
	return "'" + strings.ReplaceAll(a, "'", `'\''`) + "'"
}

// Run does the step.
func (s MacStep) Run(ctx context.Context, run Runner, out io.Writer) error {
	if s.Do != nil {
		return s.Do(ctx, run, out)
	}
	_, err := run.Run(ctx, nil, s.Argv[0], s.Argv[1:]...)
	return err
}

var macJobLabels = []string{MacBrokerLabel, MacAuthzLabel, MacSandboxLabel}

// MacUninstallSteps are the steps that remove the broker, in the order they are
// done: every job is unloaded and the wait for that to finish comes before any
// file or socket a job holds is removed, since a job still being unloaded keeps
// its sockets and one removed while it is gets made again. The broker's state
// stays.
func MacUninstallSteps() []MacStep {
	var steps []MacStep
	for _, label := range macJobLabels {
		steps = append(steps, MacStep{Argv: []string{macLaunchctl, "bootout", "system/" + label}, Tolerant: true})
	}
	steps = append(steps,
		MacStep{What: "wait for the broker's jobs to be unloaded", Do: func(ctx context.Context, run Runner, _ io.Writer) error { return WaitUnloaded(ctx, run) }},
		MacStep{Argv: []string{macSecurity, "authorizationdb", "remove", MacPresenceRight}, Tolerant: true},
		MacStep{Argv: []string{macRm, "-f", "/" + macDaemonPlist, "/" + macAuthzPlist, "/" + macSandboxPlist, macBrokerSocket, MacAuthzSocket, macSandboxSocket, "/" + macBrokerLog}},
		MacStep{What: "remove the services' jobs, property lists and accounts", Do: func(ctx context.Context, run Runner, out io.Writer) error {
			return RemoveMacServices(ctx, run, "/", out)
		}},
	)
	return steps
}

// Polling for jobs to be unloaded: how often, and for how long.
var (
	unloadPoll  = time.Second
	unloadLimit = 10 * time.Second
)

// WaitUnloaded waits, for a few seconds at most, until launchd reports none of the
// broker's jobs loaded, and fails when one still is: files are not removed from
// under a job that has not gone.
func WaitUnloaded(ctx context.Context, run Runner) error {
	return waitUnloaded(ctx, run, macJobLabels)
}

func waitUnloaded(ctx context.Context, run Runner, labels []string) error {
	deadline := time.Now().Add(unloadLimit)
	for {
		var loaded []string
		for _, l := range labels {
			if _, err := run.Run(ctx, nil, macLaunchctl, "print", "system/"+l); err == nil {
				loaded = append(loaded, l)
			}
		}
		if len(loaded) == 0 {
			return nil
		}
		if !time.Now().Add(unloadPoll).Before(deadline) {
			return fmt.Errorf("launchd still has %s loaded after %s", strings.Join(loaded, ", "), unloadLimit)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(unloadPoll):
		}
	}
}

// serviceOfAccount is the service an account was created for, by the rule the
// enrolment names accounts by (MacServiceAccount of a name MacServiceName accepts).
func serviceOfAccount(account string) (name string, ok bool) {
	name, found := strings.CutPrefix(account, macServiceAccountPrefix)
	return name, found && macServiceNamePattern.MatchString(name)
}

// RemoveMacServices removes every service the broker's CLI created: it unloads the
// job, waits for that, removes the property list under root, and deletes the
// account and its group. An account the CLI would not have made (a prefix match
// with another name) is left alone, and said so on out. Every failure is
// collected and returned.
func RemoveMacServices(ctx context.Context, run Runner, root string, out io.Writer) error {
	list, err := run.Run(ctx, nil, macDscl, ".", "-list", "/Users")
	if err != nil {
		return fmt.Errorf("list the accounts: %w", err)
	}
	var errs []error
	// `dscl . -list /Users` prints one name to a line.
	for _, line := range strings.Split(string(list), "\n") {
		account := strings.TrimSpace(line)
		if !strings.HasPrefix(account, macServiceAccountPrefix) {
			continue
		}
		name, ok := serviceOfAccount(account)
		if !ok {
			fmt.Fprintf(out, "leaving %q alone: it is not the name of an account a service was created with\n", account)
			continue
		}
		errs = append(errs, removeMacService(ctx, run, root, name))
	}
	return errors.Join(errs...)
}

func removeMacService(ctx context.Context, run Runner, root, name string) error {
	label := MacServiceLabel(name)
	var errs []error
	if _, err := run.Run(ctx, nil, macLaunchctl, "print", "system/"+label); err == nil {
		if _, err := run.Run(ctx, nil, macLaunchctl, "bootout", "system/"+label); err != nil {
			errs = append(errs, fmt.Errorf("unload %s: %w", label, err))
		} else if err := waitUnloaded(ctx, run, []string{label}); err != nil {
			errs = append(errs, err)
		}
	}
	if err := os.Remove(macServicePlistPath(root, name)); err != nil && !errors.Is(err, os.ErrNotExist) {
		errs = append(errs, fmt.Errorf("remove the property list of %s: %w", label, err))
	}
	account := MacServiceAccount(name)
	for _, record := range []string{"/Users/" + account, "/Groups/" + account} {
		if _, err := run.Run(ctx, nil, macDscl, ".", "-read", record); err != nil {
			continue // not there, or not readable: nothing to delete
		}
		if _, err := run.Run(ctx, nil, macDscl, ".", "-delete", record); err != nil {
			errs = append(errs, fmt.Errorf("delete %s: %w", record, err))
		}
	}
	return errors.Join(errs...)
}

// RestartMacSandboxHelper restarts the sandbox helper after an upgrade, but only
// if it is running: launchd starts it from the new program on the next
// connection, and restarting it ends the runs it holds.
func RestartMacSandboxHelper(ctx context.Context, run Runner, out io.Writer) error {
	state, err := run.Run(ctx, nil, macLaunchctl, "print", "system/"+MacSandboxLabel)
	if err != nil || !strings.Contains(string(state), "state = running") {
		fmt.Fprintln(out, "the sandbox helper is not running; its next start uses the new binary")
		return nil
	}
	fmt.Fprintln(out, "restarting the sandbox helper: contained runs under way end")
	_, err = run.Run(ctx, nil, macLaunchctl, "kickstart", "-k", "system/"+MacSandboxLabel)
	return err
}

var macJobs = []struct{ label, kind, plist string }{
	{MacBrokerLabel, "service", macDaemonPlist},
	{MacAuthzLabel, "presence helper", macAuthzPlist},
	{MacSandboxLabel, "sandbox helper", macSandboxPlist},
}

var macSockets = []string{macBrokerSocket, MacAuthzSocket, macSandboxSocket}

// macServiceNames lists the services the broker's CLI created accounts for.
func macServiceNames(ctx context.Context, run Runner) ([]string, error) {
	list, err := run.Run(ctx, nil, macDscl, ".", "-list", "/Users")
	if err != nil {
		return nil, fmt.Errorf("list the accounts: %w", err)
	}
	var names []string
	for _, line := range strings.Split(string(list), "\n") {
		if name, ok := serviceOfAccount(strings.TrimSpace(line)); ok {
			names = append(names, name)
		}
	}
	return names, nil
}

var macUserNameKey = regexp.MustCompile(`<key>UserName</key>\s*<string>([^<]*)</string>`)

// macAttr reads one attribute of a directory record: the number after "Key:".
func macNumber(ctx context.Context, run Runner, record, key string) (uint32, bool) {
	out, err := run.Run(ctx, nil, macDscl, ".", "-read", record, key)
	if err != nil {
		return 0, false
	}
	_, v, _ := strings.Cut(strings.TrimSpace(string(out)), ":")
	n, err := strconv.ParseUint(strings.TrimSpace(v), 10, 32)
	return uint32(n), err == nil
}

// macServiceCheck says why a `_kl_svc_` account is not one the broker's CLI made,
// or "" when it is: its id is in the range service accounts are given, and the
// property list of its label names it as the user the job runs as. A name alone
// proves nothing.
func macServiceCheck(ctx context.Context, run Runner, root, name string) string {
	account := MacServiceAccount(name)
	uid, ok := macNumber(ctx, run, "/Users/"+account, "UniqueID")
	if !ok || !macServiceUID(uid) {
		return fmt.Sprintf("its id is not in the service range %d to %d", macFirstSvcID, macLastSvcID)
	}
	body, err := os.ReadFile(macServicePlistPath(root, name)) //nolint:gosec // G304: a path under the installer's root
	if err != nil {
		return "no property list of " + MacServiceLabel(name) + " names it"
	}
	if m := macUserNameKey.FindSubmatch(body); m == nil || string(m[1]) != account {
		return "the property list of " + MacServiceLabel(name) + " does not name it as UserName"
	}
	return ""
}

// macBrokerAccount is the _keylatch user or group and whether it is the one the
// install made: an id in the service range and the description the install gives
// it. Anything else is another account of the same name and is never deleted.
type macBrokerAccount struct {
	kind, record, idKey string
	present, ours       bool
	reason              string
}

func (in *MacInstaller) brokerAccounts(ctx context.Context) []macBrokerAccount {
	out := []macBrokerAccount{{kind: "account", record: "/Users/", idKey: "UniqueID"}, {kind: "group", record: "/Groups/", idKey: "PrimaryGroupID"}}
	for i := range out {
		a := &out[i]
		if !in.has(ctx, macDscl, ".", "-read", a.record+MacAccount) {
			continue
		}
		a.present = true
		name, _ := in.Run.Run(ctx, nil, macDscl, ".", "-read", a.record+MacAccount, "RealName")
		switch id, ok := macNumber(ctx, in.Run, a.record+MacAccount, a.idKey); {
		case !ok || !macServiceUID(id):
			a.reason = fmt.Sprintf("its id is not in the service range %d to %d", macFirstSvcID, macLastSvcID)
		case !strings.Contains(string(name), "Keylatch broker"):
			a.reason = "its description is not the one the install gives it"
		default:
			a.ours = true
		}
	}
	return out
}

// macOrphanPlists are the property lists of enrolled services in LaunchDaemons.
func (in *MacInstaller) macServicePlists() []string {
	entries, err := os.ReadDir(in.path(macLaunchDaemonsDir))
	if err != nil {
		return nil
	}
	var out []string
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), macServiceLabelPrefix) && strings.HasSuffix(e.Name(), ".plist") {
			out = append(out, e.Name())
		}
	}
	return out
}

func (in *MacInstaller) has(ctx context.Context, name string, args ...string) bool {
	_, err := in.Run.Run(ctx, nil, name, args...)
	return err == nil
}

// Leftovers lists what of the broker is still on the host: loaded jobs, property
// lists, sockets, the accounts, the presence right, state and the System keychain
// item of an earlier build.
func (in *MacInstaller) Leftovers(ctx context.Context) ([]Leftover, error) {
	var out []Leftover
	for _, j := range macJobs {
		if in.has(ctx, macLaunchctl, "print", "system/"+j.label) {
			out = append(out, Leftover{j.kind, j.label + " (loaded)"})
		}
		if present(in.path(j.plist)) {
			out = append(out, Leftover{"property list", "/" + j.plist})
		}
	}
	for _, s := range macSockets {
		if present(in.path(s)) {
			out = append(out, Leftover{"socket", s})
		}
	}
	if present(in.path(macBrokerLog)) {
		out = append(out, Leftover{"log", "/" + macBrokerLog})
	}
	for _, a := range in.brokerAccounts(ctx) {
		if a.present && a.ours {
			out = append(out, Leftover{a.kind, MacAccount})
		}
	}
	names, err := macServiceNames(ctx, in.Run)
	if err != nil {
		return out, err
	}
	for _, n := range names {
		if macServiceCheck(ctx, in.Run, in.Root, n) == "" {
			out = append(out, Leftover{"service account", MacServiceAccount(n)})
		}
	}
	for _, f := range in.macServicePlists() {
		out = append(out, Leftover{"property list", "/" + path.Join(macLaunchDaemonsDir, f)})
	}
	out = append(out, in.programCopyLeftovers()...)
	if present(in.path(macStateDir)) {
		out = append(out, Leftover{"state", "/" + macStateDir})
	}
	if in.has(ctx, macSecurity, "authorizationdb", "read", MacPresenceRight) {
		out = append(out, Leftover{"presence right", MacPresenceRight})
	}
	if in.has(ctx, macSecurity, "find-generic-password", "-s", macKeychainRootService, "-a", keys.CredentialName, macSystemKeychain) {
		out = append(out, Leftover{"keychain item", macKeychainRootService})
	}
	return out, nil
}

// Purge removes everything Install put on the host and everything the broker
// made: the jobs, the property lists and sockets, the services' accounts, the
// presence right, the _keylatch account and its state. The programs that setup
// copied are removed; the ones a package installed stay. It ends with Leftovers and fails when anything is still there; run
// again after a failure it finishes the job.
func (in *MacInstaller) Purge(ctx context.Context) (PurgeResult, error) {
	if in.Euid() != 0 {
		return PurgeResult{}, ErrPurgeNotPrivileged
	}
	p := &purger{out: in.Out}
	accounts := in.brokerAccounts(ctx)
	for _, j := range macJobs {
		if !in.has(ctx, macLaunchctl, "print", "system/"+j.label) {
			p.record(j.kind, j.label, PurgeMissing, "", nil)
			continue
		}
		_, err := in.Run.Run(ctx, nil, macLaunchctl, "bootout", "system/"+j.label)
		p.record(j.kind, j.label, PurgeRemoved, "unloaded", err)
	}
	// Files are not removed from under a job that has not gone.
	if err := WaitUnloaded(ctx, in.Run); err != nil {
		p.record("service", "launchd jobs", "", "", err)
		return p.finish(in.Leftovers(ctx))
	}
	if in.has(ctx, macSecurity, "authorizationdb", "read", MacPresenceRight) {
		_, err := in.Run.Run(ctx, nil, macSecurity, "authorizationdb", "remove", MacPresenceRight)
		p.record("presence right", MacPresenceRight, PurgeRemoved, "", err)
	} else {
		p.record("presence right", MacPresenceRight, PurgeMissing, "", nil)
	}
	for _, j := range macJobs {
		p.remove("property list", in.path(j.plist), "/"+j.plist)
	}
	for _, s := range macSockets {
		p.remove("socket", in.path(s), s)
	}
	p.remove("log", in.path(macBrokerLog), "/"+macBrokerLog)
	names, err := macServiceNames(ctx, in.Run)
	if err != nil {
		p.record("service account", "listing", "", "", err)
	}
	for _, n := range names {
		if why := macServiceCheck(ctx, in.Run, in.Root, n); why != "" {
			p.record("service account", MacServiceAccount(n), PurgeKept, "not removed: "+why, nil)
			continue
		}
		p.record("service account", MacServiceAccount(n), PurgeRemoved, "with its job and property list", removeMacService(ctx, in.Run, in.Root, n))
	}
	// A property list left without its account is a job definition of ours all the same.
	for _, f := range in.macServicePlists() {
		label := strings.TrimSuffix(f, ".plist")
		if in.has(ctx, macLaunchctl, "print", "system/"+label) {
			_, _ = in.Run.Run(ctx, nil, macLaunchctl, "bootout", "system/"+label)
		}
		p.remove("property list", filepath.Join(in.path(macLaunchDaemonsDir), f), "/"+path.Join(macLaunchDaemonsDir, f))
	}
	copies := in.programCopyLeftovers()
	err = in.removeProgramCopies()
	if len(copies) == 0 {
		p.record("program copy", "/"+macLibexec, PurgeMissing, "", nil)
	}
	for _, l := range copies {
		p.record(l.Kind, l.Name, PurgeRemoved, "", err)
	}
	p.remove("state", in.path(macStateDir), "/"+macStateDir)
	if in.has(ctx, macSecurity, "find-generic-password", "-s", macKeychainRootService, "-a", keys.CredentialName, macSystemKeychain) {
		_, err := in.Run.Run(ctx, nil, macSecurity, "delete-generic-password", "-s", macKeychainRootService, "-a", keys.CredentialName, macSystemKeychain)
		p.record("keychain item", macKeychainRootService, PurgeRemoved, "", err)
	} else {
		p.record("keychain item", macKeychainRootService, PurgeMissing, "", nil)
	}
	for _, a := range accounts {
		switch {
		case !a.present:
			p.record(a.kind, MacAccount, PurgeMissing, "", nil)
		case !a.ours:
			p.record(a.kind, MacAccount, PurgeKept, "not removed: "+a.reason, nil)
		default:
			_, err := in.Run.Run(ctx, nil, macDscl, ".", "-delete", a.record+MacAccount)
			p.record(a.kind, MacAccount, PurgeRemoved, "", err)
		}
	}
	return p.finish(in.Leftovers(ctx))
}

// Installed reports whether the broker's job is set up on this host: its property
// list is in LaunchDaemons or launchd has it loaded.
func (in *MacInstaller) Installed(ctx context.Context) (bool, error) {
	return present(in.path(macDaemonPlist)) || in.has(ctx, macLaunchctl, "print", "system/"+MacBrokerLabel), nil
}

// DaemonPath is the program the broker's job runs, read from the property list.
func (in *MacInstaller) DaemonPath(context.Context) (string, error) {
	body, err := os.ReadFile(in.path(macDaemonPlist)) //nolint:gosec // G304: a path under the installer's root
	if err != nil {
		return "", err
	}
	args, err := macPlistProgram(body)
	if err != nil || len(args) == 0 {
		return "", fmt.Errorf("read the program of %s: %v", MacBrokerLabel, err)
	}
	return args[0], nil
}
