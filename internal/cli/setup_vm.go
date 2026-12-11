package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/keylatch/keylatch/internal/exitcode"
	"github.com/keylatch/keylatch/internal/gateway/token"
	"github.com/keylatch/keylatch/internal/llmcontext"
	"github.com/keylatch/keylatch/internal/onboarding"
	"github.com/keylatch/keylatch/internal/paths"
	"github.com/keylatch/keylatch/internal/presence"
	"github.com/keylatch/keylatch/internal/vmguest"
	"github.com/keylatch/keylatch/internal/vmtunnel"
)

const (
	vmActorPrefix = "vm-"
	// vmCheckTimeout bounds one run of the check script, which asks GitHub
	// once for every repository.
	vmCheckTimeout = 3 * time.Minute
	// vmTunnelTries and vmTunnelEvery are how long a new tunnel gets to come up.
	vmTunnelTries = 8
	vmTunnelEvery = 2 * time.Second
)

func newSetupVMCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "vm <destination>",
		Short: "Let a Linux VM use your GitHub repositories without holding a GitHub token",
		Long: `Let git and gh on a Linux VM reach GitHub through this computer. The VM never holds
a GitHub token: it holds a Keylatch token that works only through a connection
from this computer, and that stops working after an hour without use.

The destination is user@host, or a name from your ssh configuration. The VM needs
only sh, git and an OpenSSH server (8.0 or newer); no root and no firewall change.
You sign in with your own ssh setup; your ssh agent is not forwarded. Setup first only
looks, then asks for your consent, which lists what will be added. Only then does
Keylatch make a key of its own for this VM, which the VM allows to open one port on
its loopback and to run one script that reports, and nothing else. A background
service on this computer (a systemd user unit, or a LaunchAgent on macOS) keeps
that connection up; keep this computer on while the VM works.

The VM gets its own listener on this computer, limited to the repositories you
choose, so it cannot use another VM's repositories. The connection stays on
loopback on both sides. The token is limited to the VM's repositories. A user of the VM can still
connect to the VM's side of it, or listen on that port first and read the token
from the request, so keep other people off the VM.

Setup ends only after git ls-remote worked on the VM for each chosen repository.
Run it again to renew a token that expired, or with --choose to pick other
repositories. Remove a VM by hand: stop and delete the keylatch-vm-<host>
service, delete the guest's ~/.config/keylatch and the include.path line in its
~/.gitconfig, remove the keylatch-vm-<host> key from its ~/.ssh/authorized_keys,
and revoke the token with keylatch gateway token revoke vm-<host>.`,
		Example: `  keylatch setup vm me@devbox
  keylatch setup vm me@devbox --choose`,
		Args: cobra.ExactArgs(1),
		RunE: runSetupVM,
	}
	cmd.Flags().Bool("choose", false, "choose the repositories again")
	return cmd
}

func runSetupVM(c *cobra.Command, args []string) error {
	if llmcontext.IsLLMSession(llmcontext.DefaultLookup) {
		RecordPresenceRefusal(c.Context(), presence.ActionBindingChange)
		return withExitCode(exitcode.SecurityBlock, onboarding.ErrAgentSession.With(errors.New(setupSecurityBlockMessage(llmcontext.DefaultLookup))))
	}
	if err := requireInteractiveTerminal("setup vm", "vm_setup_terminal"); err != nil {
		return err
	}
	dest, err := vmtunnel.ParseDest(args[0])
	if err != nil {
		return withExitCode(exitcode.UserError, onboarding.ErrVMDestination.With(err))
	}
	v, err := newVMSetup(c, dest, false)
	if err != nil {
		return err
	}
	v.choose, _ = c.Flags().GetBool("choose")
	return v.run(c.Context())
}

// vmSetup is the plan of `setup vm` and of `doctor vm`, and what it needs
// from outside. The two commands run the same checks; only setup fixes.
type vmSetup struct {
	out    io.Writer
	doctor bool
	dest   vmtunnel.Dest
	name   string
	ssh    string

	// background runs ssh with the dedicated key; login runs it with the
	// person's own configuration, for the one-time install.
	background, login vmtunnel.Runner
	store             vmtunnel.Store
	svc               vmtunnel.Manager
	gw                vmGateway
	github            *githubSetup
	readLine          func() string
	sleep             func(context.Context, time.Duration)
	ports             func(int) ([]int, error)

	screen *vmScreen
	guest  vmtunnel.Guest
	have   bool
	fresh  bool
	probe  *vmtunnel.Probe
	cache  *vmtunnel.Check
	target vmtunnel.Target
	// accepted is the fingerprint of the host key the person's own ssh
	// accepted; hostKeys are the keys the VM reported that match it.
	accepted string
	hostKeys []string
	// made lists what this run added, so a failed run can take it back.
	made vmMade
	// choose asks for the repositories again; dirty means the settings on the
	// VM must be written again; waitTunnel gives a new tunnel time to come up.
	choose, dirty, waitTunnel bool
}

// vmMade records what a run added, in both places.
type vmMade struct {
	record, localKey, remoteKey, remoteFiles, token, service, listener bool
}

func (m vmMade) any() bool {
	return m.record || m.localKey || m.remoteKey || m.remoteFiles || m.token || m.service
}

func newVMSetup(c *cobra.Command, dest vmtunnel.Dest, doctor bool) (*vmSetup, error) {
	if err := vmHostSupported(); err != nil {
		return nil, err
	}
	lookup := llmcontext.DefaultLookup
	sshPath, err := vmSSHPath()
	if err != nil {
		return nil, withExitCode(exitcode.UserError, onboarding.ErrVMUnreachable.With(err))
	}
	mgr, err := vmManager()
	if err != nil {
		return nil, err
	}
	out := c.OutOrStdout()
	gh := &githubSetup{out: out, store: newDispatchedStore(loadCLIConfig(c), lookup)}
	return &vmSetup{
		out: out, doctor: doctor, dest: dest, name: dest.Name(), ssh: sshPath,
		background: vmtunnel.ExecRunner{},
		login:      vmtunnel.ExecRunner{},
		store:      vmtunnel.Store{Dir: paths.ConfigDir(lookup)},
		svc:        mgr, gw: realVMGateway{lookup: lookup}, github: gh,
		readLine: readLine, sleep: sleepContext, ports: vmtunnel.RandomPorts,
	}, nil
}

func sleepContext(ctx context.Context, d time.Duration) {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
	case <-t.C:
	}
}

// vmHostOS is the system `setup vm` runs on; tests replace it.
var vmHostOS = runtime.GOOS

// vmHostSupported refuses a computer that is not Linux or macOS, before ssh is
// looked for and before anything is read or written.
func vmHostSupported() error {
	if vmHostOS != "linux" && vmHostOS != "darwin" {
		return NewUsageError("this command needs a computer that runs Linux or macOS")
	}
	return nil
}

func vmManager() (vmtunnel.Manager, error) {
	switch vmHostOS {
	case "linux":
		dir, err := systemdUserUnitDir()
		if err != nil {
			return nil, err
		}
		return vmtunnel.Systemd{Dir: dir, Ctl: systemctlRunFunc}, nil
	case "darwin":
		home, err := os.UserHomeDir()
		if err != nil {
			return nil, err
		}
		return vmtunnel.Launchd{Dir: home + "/Library/LaunchAgents", Logs: home + "/Library/Logs", Ctl: launchctlRunFunc}, nil
	}
	return nil, NewUsageError("this command needs a computer that runs Linux or macOS")
}

// vmScreen prints the progress lines. A failure is held back so the closing
// text can come first.
type vmScreen struct {
	out     io.Writer
	failure string
}

func (s *vmScreen) Progress(m onboarding.Mark, line string) {
	switch {
	case m == onboarding.MarkWorking || line == "":
	case m == onboarding.MarkFailed:
		s.failure = line
	default:
		fmt.Fprintf(s.out, "  %s  %s\n", m, line)
	}
}

func (s *vmScreen) Ask(context.Context, string, []string) (string, error) {
	return "", onboarding.ErrInputRequired
}

func (s *vmScreen) Secret(context.Context, string) (string, error) {
	return "", onboarding.ErrInputRequired
}

// err makes a catalogue error that names this VM.
func (v *vmSetup) err(e *onboarding.NextStepError, cause error, repo ...string) *onboarding.NextStepError {
	c := *e
	r := strings.NewReplacer("{name}", v.name, "{repository}", strings.Join(repo, ""))
	c.Message = r.Replace(e.Message)
	c.Next = strings.ReplaceAll(e.Next, "<destination>", v.dest.String())
	c.Cause = cause
	return &c
}

func (v *vmSetup) text(setup, doctor string) string {
	pick := setup
	if v.doctor {
		pick = doctor
	}
	if strings.Contains(pick, "%s") {
		return fmt.Sprintf(pick, v.name)
	}
	return pick
}

func (v *vmSetup) plan() onboarding.Plan {
	ssh := onboarding.Check{ID: "ssh", OK: v.text("Connected to %s", "This computer can reach %s"), Test: v.reachable, Fix: v.connect}
	git := onboarding.Check{ID: "git", OK: v.text("Git is installed there", "Git is installed on %s"), Test: v.hasGit}
	gh := onboarding.Check{ID: "github", OK: "GitHub is connected", Test: v.github.stored, Fix: v.github.connect}
	gw := onboarding.Check{ID: "gateway", OK: v.text("", "Keylatch is running here"), Test: v.gatewayUp}
	repos := onboarding.Check{ID: "repositories", Test: v.chosen, Fix: v.pick}
	key := onboarding.Check{ID: "key", Test: v.keyWorks, Fix: v.installKey}
	listener := onboarding.Check{ID: "listener", Test: v.listener, Fix: v.serve}
	files := onboarding.Check{ID: "files", Test: v.files, Fix: v.install}
	tunnel := onboarding.Check{ID: "tunnel", OK: v.text("", "The connection to %s is up"), Test: v.tunnelUp, Fix: v.startTunnel}
	reach := onboarding.Check{ID: "reach", OK: v.text("", "%s reaches Keylatch"), Test: v.reach, Fix: v.startTunnel}
	tok := onboarding.Check{ID: "token", OK: v.text("", "The token on %s is accepted"), Test: v.tokenOK, Fix: v.deliverToken}
	cert := onboarding.Check{ID: "certificate", OK: v.text("", "%s trusts the Keylatch certificate"), Test: v.certOK, Fix: v.install}

	p := onboarding.Plan{Path: onboarding.PathVM, Prove: []onboarding.Check{{ID: "repositories-work", Test: v.prove}}}
	if v.doctor {
		p.Checks = []onboarding.Check{gw, gh, ssh, git, listener, files, tunnel, reach, tok, cert}
	} else {
		// Everything that is added comes after the person's consent: the
		// connection and the probe only read.
		p.Checks = []onboarding.Check{ssh, git, gh, gw, repos, key, listener, files, tunnel, reach, tok, cert}
	}
	for i := range p.Checks {
		if f := p.Checks[i].Fix; f != nil {
			p.Checks[i].Fix = v.fixing(f)
		}
	}
	return p
}

// fixing drops what was learned about the VM before and after a fix.
func (v *vmSetup) fixing(f func(context.Context, onboarding.Asker) error) func(context.Context, onboarding.Asker) error {
	return func(ctx context.Context, a onboarding.Asker) error {
		v.cache = nil
		defer func() { v.cache = nil }()
		return f(ctx, a)
	}
}

func (v *vmSetup) run(ctx context.Context) error {
	if !v.doctor {
		if err := v.gw.Ready(); err != nil {
			return v.fail(v.err(onboarding.ErrVMLocked, err))
		}
	}
	g, ok, err := v.store.Get(v.name)
	if err != nil || (!ok && v.doctor) {
		return v.fail(v.err(onboarding.ErrVMNotSetUp, err))
	}
	v.guest, v.have, v.fresh = g, ok, !ok
	if d, err := vmtunnel.ParseDest(g.Destination); v.doctor && err == nil {
		v.dest = d
	}
	if !v.doctor {
		if e := v.resolve(ctx); e != nil {
			return v.fail(e)
		}
	}
	v.screen = &vmScreen{out: v.out}
	v.github.screen = &githubScreen{out: v.out}
	fmt.Fprintln(v.out)
	run := onboarding.Run
	if v.doctor {
		run = onboarding.Diagnose
	}
	out := run(ctx, v.plan(), v.screen)
	if out.State == onboarding.StateFailed && !v.doctor {
		v.takeBack(context.WithoutCancel(ctx))
	}
	switch {
	case out.State == onboarding.StateFinished && v.doctor:
		fmt.Fprint(v.out, "\nEverything works.\n")
		return nil
	case out.State == onboarding.StateFinished:
		fmt.Fprintf(v.out, "\nFinished. Use git on %s as usual. Keep this computer on while you do.\nIf %s is unused for more than 1 hour, run this command again.\n", v.name, v.name)
		if v.probe != nil && v.probe.GHBypassed {
			fmt.Fprintf(v.out, "\nNote: on %s, ~/.local/bin does not come before gh in PATH, so gh there does not go through Keylatch.\nPut ~/.local/bin first in PATH there and open a new terminal.\n", v.name)
		}
		return nil
	case out.State == onboarding.StateSaved && !v.doctor:
		fmt.Fprint(v.out, "Saved, not tested yet.\n")
	}
	fmt.Fprintf(v.out, "  %s  %s\nNext: %s\n", onboarding.MarkFailed, out.Failed.Message, out.Failed.Next)
	code := exitcode.OperationFailed
	switch {
	case v.doctor:
		code = doctorExitFailure
	case errors.Is(out.Failed, onboarding.ErrCancelled):
		code = exitcode.UserError
	}
	return reported(code, nil)
}

// fail prints a failure that stopped the run before the plan began.
func (v *vmSetup) fail(e *onboarding.NextStepError) error {
	fmt.Fprintf(v.out, "  %s  %s\nNext: %s\n", onboarding.MarkFailed, e.Message, e.Next)
	if v.doctor {
		return reported(doctorExitFailure, nil)
	}
	return reported(exitcode.OperationFailed, nil)
}

func (v *vmSetup) link() vmtunnel.Link {
	return vmtunnel.Link{SSH: v.ssh, Key: v.store.KeyPath(v.name), KnownHosts: v.store.KnownHostsPath(v.name), Target: v.guest.Target()}
}

// remote runs the VM's check script through the dedicated key, once until
// something changes.
func (v *vmSetup) remote(ctx context.Context) (vmtunnel.Check, error) {
	if v.cache != nil {
		return *v.cache, nil
	}
	if !v.have {
		return vmtunnel.Check{}, v.err(onboarding.ErrVMUnreachable, nil)
	}
	if _, err := os.Stat(v.link().Key); err != nil {
		return vmtunnel.Check{}, v.err(onboarding.ErrVMUnreachable, err)
	}
	ctx, cancel := context.WithTimeout(ctx, vmCheckTimeout)
	defer cancel()
	res, err := v.background.Run(ctx, v.link().CheckArgs(), nil)
	if err != nil || res.Exit == 255 {
		return vmtunnel.Check{}, v.err(onboarding.ErrVMUnreachable, err)
	}
	c := vmtunnel.ParseCheck(res.Stdout)
	v.cache = &c
	return c, nil
}

func (v *vmSetup) reachable(ctx context.Context) error {
	if v.probe != nil {
		return nil
	}
	_, err := v.remote(ctx)
	return err
}

// keyWorks passes when the dedicated key signs in.
func (v *vmSetup) keyWorks(ctx context.Context) error {
	if v.probe != nil && !v.made.remoteKey {
		return v.err(onboarding.ErrVMKeyRefused, nil)
	}
	_, err := v.remote(ctx)
	return err
}

func (v *vmSetup) hasGit(ctx context.Context) error {
	if v.probe != nil {
		if !v.probe.Git {
			return v.err(onboarding.ErrVMNoGit, nil)
		}
		return nil
	}
	c, err := v.remote(ctx)
	if err != nil {
		return err
	}
	if c.Ran && !c.Git {
		return v.err(onboarding.ErrVMNoGit, nil)
	}
	return nil
}

func (v *vmSetup) gatewayUp(context.Context) error {
	if !v.gw.Running() {
		return onboarding.ErrGatewayNotRunning
	}
	return nil
}

func (v *vmSetup) connect(ctx context.Context, _ onboarding.Asker) error {
	args, err := vmtunnel.InteractiveArgs(v.ssh, v.dest)
	if err != nil {
		return v.err(onboarding.ErrVMDestination, err)
	}
	cands, err := v.ports(6)
	if err != nil {
		return err
	}
	script, err := vmtunnel.ProbeScript(cands)
	if err != nil {
		return err
	}
	res, err := v.login.Run(ctx, args, strings.NewReader(script))
	if err != nil || res.Exit != 0 {
		v.relay(res)
		return v.err(onboarding.ErrVMUnreachable, err)
	}
	probe, err := vmtunnel.ParseProbe(res.Stdout, cands)
	if err != nil {
		return v.err(onboarding.ErrVMUnreachable, err)
	}
	v.probe = &probe
	if !probe.Git {
		return v.err(onboarding.ErrVMNoGit, nil)
	}
	// The VM may only vouch for the key the person's own ssh accepted.
	v.accepted = vmtunnel.AcceptedHostKey(res.Stderr)
	if v.hostKeys = vmtunnel.AcceptedKeys(probe.HostKeys, v.accepted); len(v.hostKeys) == 0 {
		return v.err(onboarding.ErrVMHostKey, nil)
	}
	port := v.guest.GuestPort
	if !v.have || port == 0 {
		port = probe.FreePort
	}
	if port == 0 {
		return v.err(onboarding.ErrVMNoPort, nil)
	}
	g := v.guest
	g.Name, g.Destination, g.User, g.Host, g.SSHPort = v.name, v.dest.String(), v.target.User, v.target.Host, v.target.Port
	g.Home, g.GHPath, g.GuestPort = probe.Home, probe.GH, port
	v.guest, v.have = g, true
	return nil
}

// resolve asks ssh where the destination leads and refuses a name that is
// already used for another user or address.
func (v *vmSetup) resolve(ctx context.Context) *onboarding.NextStepError {
	t, err := vmtunnel.Resolve(ctx, v.background, v.ssh, v.dest)
	switch {
	case errors.Is(err, vmtunnel.ErrJumpHost):
		return v.err(onboarding.ErrVMJumpHost, err)
	case errors.Is(err, vmtunnel.ErrNoHostChecks):
		return v.err(onboarding.ErrVMHostChecks, err)
	case err != nil:
		return v.err(onboarding.ErrVMUnreachable, err)
	}
	if v.have && (v.guest.User != t.User || v.guest.Host != t.Host || v.guest.SSHPort != t.Port) {
		return v.err(onboarding.ErrVMNameTaken, nil)
	}
	v.target = t
	return nil
}

// installKey makes the dedicated key and allows it on the VM. It runs after
// the person agreed.
func (v *vmSetup) installKey(ctx context.Context, _ onboarding.Asker) error {
	if v.probe == nil {
		return v.err(onboarding.ErrVMKeyRefused, nil)
	}
	g := v.guest
	_, keyErr := os.Stat(v.store.KeyPath(v.name))
	pub, err := vmtunnel.LoadOrCreateKey(v.store.KeyPath(v.name), vmtunnel.KeyTag(v.name))
	if err != nil {
		return v.err(onboarding.ErrVMKeyRefused, err)
	}
	v.made.localKey = v.made.localKey || keyErr != nil
	known, err := vmtunnel.KnownHosts(v.target, v.hostKeys)
	if err != nil {
		return v.err(onboarding.ErrVMKeyRefused, err)
	}
	if err := vmtunnel.WritePrivate(v.store.KnownHostsPath(v.name), []byte(known)); err != nil {
		return v.err(onboarding.ErrVMKeyRefused, err)
	}
	checkPath, err := vmtunnel.CheckScriptPath(g.Home)
	if err != nil {
		return v.err(onboarding.ErrVMUnreachable, err)
	}
	line, err := vmtunnel.AuthorizedLine(pub, v.name, g.GuestPort, checkPath)
	if err != nil {
		return v.err(onboarding.ErrVMKeyRefused, err)
	}
	script, err := vmtunnel.KeyScript(g.Home, v.name, line)
	if err != nil {
		return v.err(onboarding.ErrVMKeyRefused, err)
	}
	v.made.remoteKey = true
	if err := v.runOnVM(ctx, script); err != nil {
		return v.err(onboarding.ErrVMKeyRefused, err)
	}
	return nil
}

// chosen passes when the person already chose repositories for this VM.
func (v *vmSetup) chosen(context.Context) error {
	if v.have && len(v.guest.Repositories) > 0 && !v.choose {
		return nil
	}
	return v.err(onboarding.ErrVMNotSetUp, nil)
}

// pick asks which repositories the VM may use and for the person's consent.
func (v *vmSetup) pick(ctx context.Context, _ onboarding.Asker) error {
	all, err := v.github.reachable(ctx)
	if err != nil {
		return err
	}
	if len(all) == 0 {
		return onboarding.ErrGitHubNoAccess
	}
	picked, step, steps := all, 1, 1
	if len(all) > 1 {
		fmt.Fprintf(v.out, "\n1 of 2  Which repositories may this VM use?\n")
		for i, r := range all {
			fmt.Fprintf(v.out, "  %d) %s\n", i+1, r)
		}
		fmt.Fprint(v.out, "Numbers, or \"all\": ")
		if picked, err = chooseRepositories(all, v.readLine()); err != nil {
			return v.err(onboarding.ErrVMChoice, err)
		}
		step, steps = 2, 2
	}
	if len(picked) > token.MaxRepositories {
		return v.err(onboarding.ErrVMTooMany, nil)
	}
	fmt.Fprintf(v.out, "\n%d of %d  Let %s read and change %s for 30 days?\n%sType \"yes\" to allow: ", step, steps, v.name, joinAnd(picked), vmConsentText(v.name))
	if strings.TrimSpace(v.readLine()) != "yes" {
		return v.err(onboarding.ErrVMNotApproved, nil)
	}
	fmt.Fprintln(v.out)
	g := v.guest
	g.Repositories = picked
	if g.HostPort == 0 {
		if g.HostPort, err = v.gw.FreePort(); err != nil {
			return v.err(onboarding.ErrVMNoPort, err)
		}
	}
	v.guest = g
	v.choose, v.dirty = false, true
	if err := v.store.Put(g); err != nil {
		return err
	}
	v.made.record = v.fresh
	return nil
}

// vmConsentText says, before anything is added, what will be added and who
// else could get in the way.
func vmConsentText(name string) string {
	return "This adds:\n" +
		"  - a key on " + name + ", which may only open one connection back to this computer;\n" +
		"  - a background connection on this computer, started when you log in;\n" +
		"  - git settings and a few files in ~/.config/keylatch on " + name + ".\n" +
		"Other people with an account on " + name + " could use that connection and could change those files.\n"
}

// chooseRepositories reads "all" or numbers like "1 3" or "1,3".
func chooseRepositories(all []string, answer string) ([]string, error) {
	answer = strings.ToLower(strings.TrimSpace(answer))
	if answer == "all" {
		return all, nil
	}
	var out []string
	for _, f := range strings.FieldsFunc(answer, func(r rune) bool { return r == ' ' || r == ',' }) {
		n, err := strconv.Atoi(f)
		if err != nil || n < 1 || n > len(all) {
			return nil, onboarding.ErrVMChoice
		}
		if r := all[n-1]; !slices.Contains(out, r) {
			out = append(out, r)
		}
	}
	if len(out) == 0 {
		return nil, onboarding.ErrVMChoice
	}
	return out, nil
}

func joinAnd(l []string) string {
	if len(l) < 2 {
		return strings.Join(l, "")
	}
	return strings.Join(l[:len(l)-1], ", ") + " and " + l[len(l)-1]
}

// listener passes when the gateway serves this VM its own listener.
func (v *vmSetup) listener(ctx context.Context) error {
	if !v.have || !v.gw.ListenerMatches(v.guest) {
		return v.err(onboarding.ErrVMNotSetUp, nil)
	}
	for i := 0; ; i++ {
		if v.gw.ListenerUp(v.guest.HostPort) {
			return nil
		}
		if !v.waitTunnel || i >= vmTunnelTries {
			return v.err(onboarding.ErrVMListenerDown, nil)
		}
		v.sleep(ctx, vmTunnelEvery)
	}
}

func (v *vmSetup) serve(ctx context.Context, _ onboarding.Asker) error {
	v.made.listener = v.fresh
	if err := v.gw.Apply(ctx, v.guest); err != nil {
		return err
	}
	v.waitTunnel = true
	return nil
}

func (v *vmSetup) files(ctx context.Context) error {
	if v.dirty {
		return v.err(onboarding.ErrVMInstallFailed, nil)
	}
	c, err := v.remote(ctx)
	if err != nil {
		return err
	}
	if !c.Files {
		return v.err(onboarding.ErrVMInstallFailed, nil)
	}
	return nil
}

// install writes the guest files and the check script, over ssh standard input.
func (v *vmSetup) install(ctx context.Context, _ onboarding.Asker) error {
	ca, err := v.gw.CAPEM()
	if err != nil {
		return v.err(onboarding.ErrVMInstallFailed, err)
	}
	g := v.guest
	cfg := vmguest.Config{
		Home: g.Home, Owners: g.Owners(), Repositories: g.Repositories,
		Listener: fmt.Sprintf("127.0.0.1:%d", g.GuestPort), CAPEM: ca, GHPath: g.GHPath,
	}
	if cfg.Validate() != nil {
		cfg.GHPath = ""
	}
	check, err := vmtunnel.CheckScript(cfg)
	if err != nil {
		return v.err(onboarding.ErrVMInstallFailed, err)
	}
	script, err := vmtunnel.InstallScript(cfg, check)
	if err != nil {
		return v.err(onboarding.ErrVMInstallFailed, err)
	}
	v.made.remoteFiles = true
	if err := v.runOnVM(ctx, script); err != nil {
		return v.err(onboarding.ErrVMInstallFailed, err)
	}
	v.dirty = false
	return nil
}

func (v *vmSetup) runOnVM(ctx context.Context, script string) error {
	args, err := vmtunnel.InteractiveArgs(v.ssh, v.dest)
	if err != nil {
		return err
	}
	res, err := v.login.Run(ctx, args, strings.NewReader(script))
	if err != nil {
		return err
	}
	if res.Exit != 0 {
		v.relay(res)
		return fmt.Errorf("the script on %s ended with status %d", v.name, res.Exit)
	}
	if v.accepted != "" && vmtunnel.AcceptedHostKey(res.Stderr) != v.accepted {
		return errors.New("the host key changed during setup")
	}
	return nil
}

// relay shows the few lines Keylatch's own scripts wrote on the VM, and
// nothing else the VM sent.
func (v *vmSetup) relay(res vmtunnel.Result) {
	for _, l := range vmtunnel.SafeStderr(res.Stderr) {
		fmt.Fprintf(v.out, "  %s\n", l)
	}
}

func (v *vmSetup) tunnelUp(context.Context) error {
	if active, _ := v.svc.Active(v.name); !active {
		return v.err(onboarding.ErrVMTunnelDown, nil)
	}
	return nil
}

func (v *vmSetup) startTunnel(context.Context, onboarding.Asker) error {
	argv := v.link().TunnelArgs(v.guest.GuestPort, v.guest.HostPort)
	v.made.service = true
	if err := v.svc.Install(vmtunnel.Service{Name: v.name, Argv: argv}); err != nil {
		return v.err(onboarding.ErrVMServiceFailed, err)
	}
	v.waitTunnel = true
	return nil
}

// reach passes when the VM sees the listener: with a made-up password the
// listener must answer 407.
func (v *vmSetup) reach(ctx context.Context) error {
	for i := 0; ; i++ {
		c, err := v.remote(ctx)
		if err != nil {
			return err
		}
		if c.Reach {
			v.waitTunnel = false
			return nil
		}
		if !v.waitTunnel || i >= vmTunnelTries {
			v.waitTunnel = false
			return v.err(onboarding.ErrVMNoReach, nil)
		}
		v.cache = nil
		v.sleep(ctx, vmTunnelEvery)
	}
}

func (v *vmSetup) tokenOK(ctx context.Context) error {
	c, err := v.remote(ctx)
	if err != nil {
		return err
	}
	if !c.TokenFile || !c.Token {
		return v.err(onboarding.ErrVMTokenRejected, nil)
	}
	return nil
}

func (v *vmSetup) certOK(ctx context.Context) error {
	c, err := v.remote(ctx)
	if err != nil {
		return err
	}
	if !c.Cert {
		return v.err(onboarding.ErrVMCertificate, nil)
	}
	return nil
}

func (v *vmSetup) deliverToken(ctx context.Context, _ onboarding.Asker) error {
	actor := vmActorPrefix + v.name
	summary := fmt.Sprintf("Give %s a Keylatch token limited to %s. With it, git and gh on %s can read and change code and pull requests in those repositories, but nothing else, through a connection from this computer. It works for an hour at a time while it is used, and for 30 days at most. Anyone who can read the token file on %s can use it until then.", v.name, strings.Join(v.guest.Repositories, ", "), v.name, v.name)
	jwt, id, err := v.gw.MintToken(ctx, actor, summary, v.guest.Repositories)
	if err != nil {
		return err
	}
	v.made.token = true
	script, err := vmtunnel.TokenScript(v.guest.Home, jwt)
	if err == nil {
		err = v.runOnVM(ctx, script)
	}
	if err != nil {
		_ = v.gw.Revoke(id)
		return v.err(onboarding.ErrVMInstallFailed, err)
	}
	return v.gw.RevokeOthers(actor, id)
}

// takeBack removes what a failed first run added, here and on the VM as far
// as they can be reached, and says what is left. A VM that was set up before
// keeps what it had.
func (v *vmSetup) takeBack(ctx context.Context) {
	if !v.fresh || !v.made.any() {
		return
	}
	var left []string
	if v.made.service {
		if err := v.svc.Remove(v.name); err != nil {
			left = append(left, "the background connection on this computer (service keylatch-vm-"+v.name+")")
		}
	}
	if v.made.token {
		if err := v.gw.RevokeOthers(vmActorPrefix+v.name, ""); err != nil {
			left = append(left, "a token (revoke it with keylatch gateway token revoke "+vmActorPrefix+v.name+" --all)")
		}
	}
	if v.made.remoteKey || v.made.remoteFiles || v.made.token {
		script, err := vmtunnel.UninstallScript(v.guest.Home, v.name)
		if err == nil {
			err = v.runOnVM(ctx, script)
		}
		if err != nil {
			left = append(left, "the key and settings on "+v.name+" (see the guide for taking them off by hand)")
		}
	}
	if v.made.record {
		_ = v.store.Remove(v.name)
	}
	if v.made.localKey || v.made.remoteKey {
		if err := v.store.RemoveFiles(v.name); err != nil {
			left = append(left, "the key files in "+filepath.Dir(v.store.KeyPath(v.name)))
		}
	}
	if v.made.listener {
		left = append(left, "the listener for "+v.name+" in Keylatch's settings on this computer (remove it with keylatch gateway apply)")
	}
	if len(left) == 0 {
		fmt.Fprintf(v.out, "  Removed what this run added.\n")
		return
	}
	fmt.Fprintf(v.out, "  Left behind: %s.\n", strings.Join(left, "; "))
}

// prove is the real request: git ls-remote on the VM, for every repository.
func (v *vmSetup) prove(ctx context.Context) error {
	c, err := v.remote(ctx)
	if err != nil {
		return err
	}
	for _, r := range v.guest.Repositories {
		if !c.Repos[r] {
			return v.err(onboarding.ErrVMRepository, nil, r)
		}
		v.screen.Progress(onboarding.MarkOK, fmt.Sprintf("%s can use %s", v.name, r))
	}
	return nil
}
