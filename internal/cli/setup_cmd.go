package cli

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"runtime"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/keylatch/keylatch/internal/backend"
	"github.com/keylatch/keylatch/internal/backend/bw"
	"github.com/keylatch/keylatch/internal/backend/dispatch"
	"github.com/keylatch/keylatch/internal/bootstrap"
	"github.com/keylatch/keylatch/internal/brokerd"
	"github.com/keylatch/keylatch/internal/config"
	kexec "github.com/keylatch/keylatch/internal/exec"
	"github.com/keylatch/keylatch/internal/exitcode"
	"github.com/keylatch/keylatch/internal/llmcontext"
	"github.com/keylatch/keylatch/internal/onboarding"
	"github.com/keylatch/keylatch/internal/paths"
	"github.com/keylatch/keylatch/internal/store"
	"github.com/spf13/cobra"
)

// stdinScannerFn constructs a new bufio.Scanner over os.Stdin.
// Declared as a var so tests can replace it with a scanner over a pipe or
// bytes.Buffer without touching os.Stdin at package-init time.
//
// Lazy init replaces the package-level stdinScanner to preserve test isolation.
var stdinScannerFn = func() *bufio.Scanner {
	return bufio.NewScanner(os.Stdin)
}

var (
	scannerOnce   = &sync.Once{}
	sharedScanner *bufio.Scanner
)

// storeNewResolver returns a store.Resolver backed by the real exec runner.
// Declared as a var so tests can stub it without binary substitution.
var storeNewResolver = func() *store.Resolver {
	return store.NewResolver(kexec.DefaultRunner)
}

// docsURL is the one domain setup points people to.
const docsURL = "https://keylatch.dev"

// setupOpts are the answers setup was given on the command line and how it
// may ask for the rest.
type setupOpts struct {
	vault, connect, broker string
	agents                 []string
	yes, force, noDaemon   bool
	advanced               bool
	fromEnv                bool
	stdinFields            []string
	// interactive is true when a person answers prompts. A run with --yes,
	// --non-interactive, --from-env or --stdin-field never prompts.
	interactive bool
}

// wants reports whether a run that never prompts does the step: only the
// steps its flags ask for, or every step with --yes. The vault is always
// needed, so a missing one is an error rather than a silent skip.
func (o setupOpts) wants(id onboarding.StepID, brokerFlagSet bool) bool {
	if o.interactive || o.yes {
		return true
	}
	switch id {
	case onboarding.StepVault:
		return true
	case onboarding.StepConnect:
		return o.connect != ""
	case onboarding.StepBroker:
		return brokerFlagSet
	case onboarding.StepAgents:
		return len(o.agents) > 0
	}
	return false
}

func readSetupOpts(c *cobra.Command) setupOpts {
	f := c.Flags()
	o := setupOpts{}
	o.vault, _ = f.GetString("vault")
	o.connect, _ = f.GetString("connect")
	o.broker, _ = f.GetString("broker")
	o.agents, _ = f.GetStringSlice("agents")
	o.yes, _ = f.GetBool("yes")
	o.force, _ = f.GetBool("force")
	o.noDaemon, _ = f.GetBool("no-daemon-start")
	o.advanced, _ = f.GetBool("advanced")
	o.fromEnv, _ = f.GetBool("from-env")
	o.stdinFields, _ = f.GetStringArray("stdin-field")
	nonInteractive, _ := f.GetBool("non-interactive")
	o.interactive = !o.yes && !nonInteractive && !o.fromEnv && len(o.stdinFields) == 0
	o.vault = strings.ToLower(strings.TrimSpace(o.vault))
	return o
}

// setupResult is the machine-readable outcome a run that never prompts writes
// to stderr as its last line.
type setupResult struct {
	OK       bool                   `json:"ok"`
	Vault    string                 `json:"vault,omitempty"`
	Policy   string                 `json:"policy,omitempty"`
	Steps    []onboarding.StepState `json:"steps"`
	Doctor   *setupDoctorSummary    `json:"doctor,omitempty"`
	Warnings []string               `json:"warnings,omitempty"`
	Try      string                 `json:"try,omitempty"`
	// Allow is the command that lets commands you run yourself use the
	// connection, when the default policy refuses them. It needs a terminal.
	Allow string                `json:"allow,omitempty"`
	Error *onboarding.ErrorCopy `json:"error,omitempty"`
}

// setupDoctorSummary is the doctor verdict setup ends with.
type setupDoctorSummary struct {
	OK   bool `json:"ok"`
	Fail int  `json:"fail"`
	Warn int  `json:"warn"`
}

// setupRun is one run of the guided setup.
type setupRun struct {
	c    *cobra.Command
	o    setupOpts
	flow *onboarding.Flow
	// out gets the progress text: stdout for a person, stderr otherwise, so a
	// script's stdout stays empty.
	out    io.Writer
	result setupResult
	// connection is the connection the connect step added or found, for the
	// try step.
	connection string
}

func (r *setupRun) say(format string, args ...any) { fmt.Fprintf(r.out, format+"\n", args...) }

// ctx returns the command's context.
func (r *setupRun) ctx() context.Context {
	if ctx := r.c.Context(); ctx != nil {
		return ctx
	}
	return context.Background()
}

// ask prints prompt and reads one line. A closed input is not an answer: it
// returns ErrInputRequired, so a run with nobody to ask stops with the flag to
// pass instead of choosing for them.
func (r *setupRun) ask(prompt string) (string, error) {
	fmt.Fprint(r.out, prompt)
	line, ok := readAnswer()
	if !ok {
		fmt.Fprintln(r.out)
		return "", onboarding.ErrInputRequired
	}
	return strings.TrimSpace(line), nil
}

// choose shows the choices of a step in order and returns the id of the one
// picked by number or id. An empty answer takes def.
func (r *setupRun) choose(text onboarding.StepCopy, def string, notes map[string]string) (string, error) {
	r.say("%s", text.Prompt)
	defIdx := 0
	for i, ch := range text.Choices {
		mark := ""
		if ch.ID == def {
			mark, defIdx = " (default)", i+1
		}
		r.say("  %d) %s%s  %s", i+1, ch.Label, mark, ch.Hint)
		if n := notes[ch.ID]; n != "" {
			r.say("     %s", n)
		}
	}
	for {
		line, err := r.ask(fmt.Sprintf("Choose [%d]: ", defIdx))
		if err != nil {
			return "", err
		}
		if line == "" {
			return def, nil
		}
		for i, ch := range text.Choices {
			if strings.EqualFold(line, ch.ID) || line == fmt.Sprint(i+1) {
				return ch.ID, nil
			}
		}
		r.say("Please answer with a number from the list.")
	}
}

// confirm asks a yes or no question whose default is Yes.
func (r *setupRun) confirm(prompt string) (bool, error) {
	line, err := r.ask(prompt + " (Y/n): ")
	if err != nil {
		return false, err
	}
	switch strings.ToLower(line) {
	case "", "y", "yes":
		return true, nil
	}
	return false, nil
}

// setupOnWSL reports whether setup runs inside WSL. Tests replace it.
var setupOnWSL = brokerd.OnWSL

// wslNotice is shown before setup saves anything on WSL. It says only what is
// certain; the Windows risk is named as a possibility, and the technical
// reason is in docs/guides/broker-linux.md.
const wslNotice = "Keylatch works in WSL, with less protection than on ordinary Linux: " +
	"programs running on Windows may be able to get around it. " +
	"Keep using it only if you trust the programs on this PC."

// setupEnv describes this machine to the flow.
var setupEnv = func() onboarding.Env {
	return onboarding.Env{
		Path:           onboarding.PathCLI,
		GOOS:           runtime.GOOS,
		BrokerPlatform: setupBrokerHost.platform(),
		Assets:         onboarding.BuildAssets(),
	}
}

// newSetupCmd returns the `keylatch setup` command: the guided first run.
func newSetupCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "setup",
		Args:  cobra.NoArgs,
		Short: "Guided first run: vault, provider, broker, agents, check, test request",
		Long: `setup walks you through the first run in six steps and can be re-run: a step
that is already done shows as done and is not asked again.

  1. vault    choose where keys are kept: the OS keychain, 1Password or Bitwarden
  2. connect  search the catalog, pick a provider, point to an item in your vault
              or paste the key (nothing is shown as you type), then one test call
  3. broker   install the system broker, which moves keys out of your account
  4. agents   install the guard and the state read denies into each agent harness
              found, with the diff shown, and offer to start it through run --agent
  5. check    run doctor and show only what failed, with the command that fixes it
  6. try      print one keylatch run command that makes a request, and run it on
              request

Unattended use: each prompt has a flag with the same choices. --yes accepts the
default of every prompt and never asks; the other flags answer one prompt each.
Without --yes, --non-interactive runs only the steps whose flags are given. The
vault is always needed: pass --vault, or have one set up already. With --yes and
no --vault the vault is the OS keychain: an unattended run never picks a
password manager for you.

  keylatch setup --vault keychain --connect openrouter --from-env --agents claude-code --broker=no --yes

An unattended run never changes a vault that is already set up, nor the
Bitwarden server or organization, unless you pass --force; inside an AI session
it never does. It installs each agent's guard and read denies but does not write
the shell alias or the wrapper: run keylatch setup agent <name> for that.

--yes prints the test command and does not run it, because it makes a network
request to the provider; run the printed command yourself. When the default
policy would refuse that command, the result also holds "allow", the command
that permits it; it asks for your presence, so run it in a terminal. An
interactive run offers it, with No as the default.

A run that never prompts writes one JSON object as the last line of stderr and
nothing to stdout:

  {"ok":true,"vault":"keychain","policy":"created","steps":[{"id":"vault","status":"done",...}],
   "doctor":{"ok":true,"fail":0,"warn":0},"try":"keylatch run <connection> -- ...",
   "allow":"keylatch policy allow <connection> --as host --runtime gateway","warnings":[...]}

On a failure "error" holds the code, a message and
the "next" command to run. "vault" names the vault in use, "doctor" appears when
the check ran, and "try" and "allow" appear when there is a command to run.

--broker=yes installs the system broker without asking, --broker=no skips it and
--broker=auto (the default) asks a person and otherwise prints the command to
run later. ` + onboarding.BrokerSudoNote + ` --broker=yes needs a terminal and refuses to run from an AI
session. Where the broker cannot run (Linux without systemd, WSL 2), setup says
why and finishes in in-user mode.

A secret for --connect comes from --from-env (the provider's own environment
variable, such as OPENAI_API_KEY) or --stdin-field <name>=@- with the key piped
in on standard input. A value written on the command line is refused, since
other processes on the machine can read it.

Exit codes:
  0  success
  1  user error (missing answer, invalid flag, key not found)
  2  security block (AI session, or a vault change from one)
  5  operation failed (vault, provider, agents or check)`,
		RunE: runSetup,
	}
	cmd.Flags().Bool("force", false, "re-run every step even if it is already done")
	cmd.Flags().String("vault", "", "vault to keep keys in: keychain, 1password or bitwarden")
	cmd.Flags().String("connect", "", "provider to connect (a catalog id)")
	cmd.Flags().StringSlice("agents", nil, "agent harnesses to set up, comma-separated (for example claude-code,codex)")
	cmd.Flags().Bool("yes", false, "accept the default of every prompt and never ask")
	cmd.Flags().String("broker", setupBrokerAuto, "install the system broker: auto (ask; without a prompt, print the command), yes or no")
	cmd.PreRunE = validateSetupBrokerFlag
	cmd.Flags().Bool("non-interactive", false, "fail instead of prompting when required fields are missing")
	cmd.Flags().Bool("from-env", false, "read the key from the provider's own environment variable (for example OPENAI_API_KEY)")
	cmd.Flags().StringArray("stdin-field", nil, "supply a field as <name>=@-; the value is read from standard input")
	cmd.Flags().Bool("advanced", false, "also name the vaults that setup vault can set up")
	cmd.Flags().Bool("no-daemon-start", false, "skip gateway start (useful in CI or restricted environments)")
	cmd.Flags().String("config", "", "path to keylatch.yaml config file")
	cmd.Flags().String("server", "", "Bitwarden server URL for a self-hosted or Vaultwarden server (https only)")
	cmd.Flags().String("organization-id", "", "Bitwarden organization ID")
	cmd.Flags().StringArray("namespace", nil, "default vault namespace, or <namespace>=<collection> to place that namespace's items in a Bitwarden organization collection (repeatable)")
	return cmd
}

// setupSecurityBlockMessage builds the message printed when interactive setup
// refuses to run because llmcontext.IsLLMSession detected an AI session. It
// names the concrete triggering signals instead of a generic refusal, without
// weakening the guard (there is no override flag).
func setupSecurityBlockMessage(env llmcontext.Lookup) string {
	var b strings.Builder
	b.WriteString("setup must be run interactively, not inside an AI session.")
	if reasons := llmcontext.Reasons(env); len(reasons) > 0 {
		fmt.Fprintf(&b, "\n  blocked: agent session signals: %s.", strings.Join(reasons, ", "))
	}
	b.WriteString("\n  Run setup yourself in a terminal outside the agent, or answer every prompt with flags and --yes.")
	return b.String()
}

// probeOSKeychain reports why the OS keychain cannot be used in this session, or nil.
func probeOSKeychain() error {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	return bootstrap.ProbeOSKeychain(ctx)
}

func runSetup(c *cobra.Command, _ []string) error {
	o := readSetupOpts(c)
	if o.interactive && llmcontext.IsLLMSession(llmcontext.DefaultLookup) {
		return withExitCode(exitcode.SecurityBlock, onboarding.ErrAgentSession.With(errors.New(setupSecurityBlockMessage(llmcontext.DefaultLookup))))
	}
	if err := checkSetupFlags(c, o); err != nil {
		return err
	}
	if !o.interactive {
		// A script reads the result on stderr; stdout stays empty, including what
		// the commands setup runs write.
		c.SetOut(c.ErrOrStderr())
	}
	env := setupEnv()
	r := &setupRun{c: c, o: o, out: c.OutOrStdout()}
	flow, err := onboarding.New(env, onboarding.ProbeFunc(func(id onboarding.StepID) onboarding.Observation { return r.observe(id) }))
	if err != nil {
		return withExitCode(exitcode.OperationFailed, onboarding.ErrSetupFlag.With(err))
	}
	r.flow = flow
	return r.run()
}

// checkSetupFlags rejects the flag combinations that cannot work.
func checkSetupFlags(c *cobra.Command, o setupOpts) error {
	bad := func(format string, args ...any) error {
		return withExitCode(exitcode.UserError, onboarding.ErrSetupFlag.With(fmt.Errorf(format, args...)))
	}
	if o.vault != "" && !isVaultID(o.vault) {
		return withExitCode(exitcode.UserError, onboarding.ErrVaultUnknown.With(fmt.Errorf("--vault %s", shown(o.vault))))
	}
	server, _ := c.Flags().GetString("server")
	org, _ := c.Flags().GetString("organization-id")
	ns, _ := c.Flags().GetStringArray("namespace")
	_, mapping, nsErr := splitNamespaceFlags(ns)
	if nsErr != nil {
		return bad("%v", nsErr)
	}
	if (server != "" || org != "" || len(mapping) > 0) && o.vault != "" && o.vault != vaultBitwarden {
		return bad("--server, --organization-id and --namespace <namespace>=<collection> apply to --vault bitwarden only")
	}
	if server != "" && !strings.HasPrefix(server, "https://") {
		return bad("--server must be an https:// URL")
	}
	if len(mapping) > 0 && org == "" {
		return bad("--namespace <namespace>=<collection> needs --organization-id")
	}
	fields, err := ResolveStdinFields(o.stdinFields)
	if err != nil {
		return bad("%v", err)
	}
	// A value on the command line is already visible to other processes, so it is
	// refused before anything runs rather than used. Neither the name nor the
	// value is echoed: either may be a pasted key.
	for i, kv := range o.stdinFields {
		if fields[kv[:strings.IndexByte(kv, '=')]] != stdinValue {
			return bad("--stdin-field #%d gives the key on the command line, where other processes on this machine can read it; pipe it in with --stdin-field <name>=@- or use --from-env", i+1)
		}
	}
	return nil
}

// run walks the steps in order.
func (r *setupRun) run() error {
	if r.o.interactive {
		r.say("Welcome to Keylatch.")
		r.say("Keylatch keeps your API keys out of AI tools and lets you audit what was used.")
		r.say("")
		for _, h := range r.flow.Hints() {
			r.say("%s", h)
		}
	}
	if setupOnWSL() {
		if r.o.interactive {
			r.say("%s", wslNotice)
			r.say("")
		} else {
			r.result.Warnings = append(r.result.Warnings, wslNotice)
			r.say("warning: %s", wslNotice)
		}
	}
	brokerSet := r.c.Flags().Changed("broker")
	var failure error
	for _, id := range onboarding.Steps() {
		st := r.flow.StateOf(id)
		text := r.flow.Text(id)
		switch {
		case st.Status == onboarding.StatusNotApplicable:
			continue
		case st.Status == onboarding.StatusDone && !r.o.force:
			r.say("[done] %s", text.Title)
			continue
		}
		if !r.o.wants(id, brokerSet) {
			r.flow.Record(id, onboarding.Observation{Status: onboarding.StatusSkipped})
			continue
		}
		r.say("")
		r.say("== %s", text.Title)
		if err := r.step(id); err != nil {
			r.flow.Record(id, onboarding.Observation{Status: onboarding.StatusFailed, Err: err})
			failure = err
			break
		}
	}
	return r.finish(failure)
}

func (r *setupRun) step(id onboarding.StepID) error {
	switch id {
	case onboarding.StepVault:
		return r.stepVault()
	case onboarding.StepConnect:
		return r.stepConnect()
	case onboarding.StepBroker:
		return r.stepBroker()
	case onboarding.StepAgents:
		return r.stepAgents()
	case onboarding.StepCheck:
		return r.stepCheck()
	case onboarding.StepTry:
		return r.stepTry()
	}
	return nil
}

// finish prints the closing summary and, for a run that never prompts, the
// JSON result as the last line of stderr. It returns the failure the run
// stopped with, carrying its exit code; a run that never prompts has already
// said everything in the result, so its error prints nothing more.
func (r *setupRun) finish(failure error) error {
	r.result.OK = failure == nil
	r.result.Steps = r.flow.State()
	if r.result.Vault == "" {
		r.result.Vault = vaultOfBackend(configuredBackend(r.c))
	}
	if failure != nil {
		var n *onboarding.NextStepError
		if !errors.As(failure, &n) {
			n = onboarding.ErrSetupFlag
		}
		pub := n.Public()
		r.result.Error = &pub
	}
	if !r.o.interactive {
		b, _ := json.Marshal(r.result)
		fmt.Fprintln(r.c.ErrOrStderr(), string(b))
		if failure != nil {
			return &CLIError{Class: "SetupFailed", Code: setupExitCode(failure), Message: failure.Error(), Quiet: true, Cause: failure}
		}
		return nil
	}
	if failure == nil {
		r.say("")
		if r.flow.StateOf(onboarding.StepTry).Status == onboarding.StatusDone {
			r.say("You're set up! Docs: %s", docsURL)
		} else {
			r.say("Setup is done, but nothing has been tested yet.")
			if r.result.Try != "" {
				r.say("Try it: %s", r.result.Try)
			}
			r.say("Docs: %s", docsURL)
		}
		return nil
	}
	return withExitCode(setupExitCode(failure), failure)
}

// setupExitCode is the exit code of a failed run: the code the error already
// carries, 1 for a missing or invalid answer, 5 for an operation that failed.
func setupExitCode(err error) int {
	var ce *CLIError
	var cd *codedError
	var rp *reportedError
	switch {
	case errors.As(err, &ce):
		return ce.Code
	case errors.As(err, &cd):
		return cd.code
	case errors.As(err, &rp):
		return rp.code
	}
	var n *onboarding.NextStepError
	if errors.As(err, &n) {
		switch n.Code {
		case onboarding.ErrInputRequired.Code, onboarding.ErrSetupFlag.Code, onboarding.ErrVaultUnknown.Code, onboarding.ErrConnectKeyMissing.Code, onboarding.ErrVaultChangeForce.Code:
			return exitcode.UserError
		case onboarding.ErrAgentSession.Code, onboarding.ErrVaultChangeBlocked.Code:
			return exitcode.SecurityBlock
		}
	}
	return exitcode.OperationFailed
}

// observe is the probe: it reads the machine to say which steps are done.
func (r *setupRun) observe(id onboarding.StepID) onboarding.Observation {
	switch id {
	case onboarding.StepVault:
		return observeVault(r.c, r.o.vault)
	case onboarding.StepConnect:
		// A provider named with --connect is done when that one exists; without
		// the flag any connection means the step is done.
		have := setupConnections(r.c)
		if (r.o.connect == "" && len(have) > 0) || slices.Contains(have, r.o.connect) {
			return onboarding.Observation{Status: onboarding.StatusDone}
		}
	case onboarding.StepBroker:
		if setupBrokerHost.installed(llmcontext.DefaultLookup) {
			return onboarding.Observation{Status: onboarding.StatusDone}
		}
	case onboarding.StepAgents:
		if agentsDone(r.o.agents, installedAgents()) {
			return onboarding.Observation{Status: onboarding.StatusDone}
		}
	}
	return onboarding.Observation{Status: onboarding.StatusPending}
}

// splitNamespaceFlags separates the --namespace values: a plain name is the
// default namespace (the last one wins), name=collection maps a namespace to a
// Bitwarden organization collection.
func splitNamespaceFlags(values []string) (defaultNS string, mapping map[string]string, err error) {
	for _, v := range values {
		ns, collection, mapped := strings.Cut(v, "=")
		if !mapped {
			defaultNS = v
			continue
		}
		ns, collection = strings.TrimSpace(ns), strings.TrimSpace(collection)
		if ns == "" || collection == "" {
			return "", nil, fmt.Errorf("--namespace %q: use <namespace>=<collection>", v)
		}
		if mapping == nil {
			mapping = map[string]string{}
		}
		mapping[ns] = collection
	}
	return defaultNS, mapping, nil
}

// applySetupOptions stores the options setup was given: the vault
// server, organization and namespace-to-collection map for Bitwarden, and the
// default namespace.
func applySetupOptions(c *cobra.Command, selectedBackend, server, orgID, namespace string, mapping map[string]string) error {
	cfgPath := paths.Config(llmcontext.DefaultLookup)
	cfg, err := loadConfigOrWarn(c, cfgPath)
	if err != nil {
		return err
	}
	cfg.Backend = selectedBackend
	if namespace != "" {
		cfg.DefaultNamespace = namespace
	}
	if selectedBackend == "bw" && (server != "" || orgID != "" || len(mapping) > 0) {
		if cfg.BW == nil {
			cfg.BW = &config.BWConfig{Bin: "bw"}
		}
		if server != "" {
			cfg.BW.Server = server
		}
		if orgID != "" {
			cfg.BW.OrganizationID = orgID
		}
		if len(mapping) > 0 {
			if cfg.BW.Namespaces == nil {
				cfg.BW.Namespaces = map[string]string{}
			}
			for ns, collection := range mapping {
				cfg.BW.Namespaces[ns] = collection
			}
		}
		if err := cfg.BW.Validate(); err != nil {
			return err
		}
	}
	if err := config.Save(cfgPath, cfg); err != nil {
		return fmt.Errorf("save config: %w", err)
	}
	return nil
}

// stdinValue is the only --stdin-field value setup accepts: read the field from standard input.
const stdinValue = "@-"

// ResolveStdinFields parses --stdin-field key=value flags into a map.
// Fields must be in "key=value" form; malformed entries are returned as errors.
// Exported for testing.
func ResolveStdinFields(stdinFields []string) (map[string]string, error) {
	out := make(map[string]string, len(stdinFields))
	for i, kv := range stdinFields {
		idx := strings.IndexByte(kv, '=')
		if idx < 1 {
			return nil, fmt.Errorf("--stdin-field #%d must be in key=value form", i+1)
		}
		out[kv[:idx]] = kv[idx+1:]
	}
	return out, nil
}

// setupUnlockBW asks for the Bitwarden master password at the terminal, unlocks
// the vault and keeps the session sealed for its default lifetime.
func setupUnlockBW(c *cobra.Command, ctx context.Context, env llmcontext.Lookup) error {
	cfg := loadCLIConfig(c)
	cfg.Backend = "bw"
	dispatch.ClearCached()
	// The unlocked instance is for this call only; later store calls select afresh.
	defer dispatch.ClearCached()

	b, err := dispatch.Select(ctx, cfg, env)
	if err != nil {
		if errors.Is(err, backend.ErrUnavailable) {
			return fmt.Errorf("bitwarden CLI not available; run: brew install bitwarden-cli")
		}
		return err
	}
	bwBackend, ok := b.(*bw.BitwardenBackend)
	if !ok {
		return fmt.Errorf("backend is not a BitwardenBackend")
	}

	password, err := promptHidden("  Bitwarden master password")
	if err != nil {
		return fmt.Errorf("failed to read master password: %w", err)
	}
	token, unlockErr := bwBackend.Unlock(ctx, password)
	zeroBytes(password)
	if unlockErr != nil {
		if errors.Is(unlockErr, backend.ErrLocked) {
			return fmt.Errorf("unlock failed — invalid master password")
		}
		return fmt.Errorf("unlock failed: %w", unlockErr)
	}

	if err := saveBWSession(env, token, bw.DefaultSessionTTL); err != nil {
		return fmt.Errorf("unlocked but failed to keep the session: %w", err)
	}

	fmt.Fprintf(c.OutOrStdout(), "  Bitwarden vault unlocked; session kept sealed (expires in %s)\n", bw.DefaultSessionTTL)
	return nil
}

// checkOPAuthReady reports whether the 1Password CLI has a usable
// authenticated session (service-account token, or an existing `op signin`/
// biometric session) by running a cheap `op whoami` probe. Returns nil when
// ready, or an error describing why it is not.
func checkOPAuthReady(ctx context.Context, env llmcontext.Lookup) error {
	if env("OP_SERVICE_ACCOUNT_TOKEN") != "" {
		return nil
	}
	binPath, findErr := exec.LookPath("op")
	if findErr != nil {
		return fmt.Errorf("op CLI not found on PATH")
	}
	_, _, exitCode, runErr := kexec.DefaultRunner.Run(ctx, binPath, []string{"whoami", "--format=json"}, nil)
	if runErr != nil || exitCode != 0 {
		return fmt.Errorf("not signed in")
	}
	return nil
}

// loadConfigOrWarn loads the config at cfgPath, classifying failures into
// three distinct cases so a transient/permission
// read failure is never treated the same as a genuinely corrupt file —
// which would otherwise let the caller silently overwrite (via
// config.Save's rename, which only needs directory write permission, not
// permission on the target file itself) a perfectly healthy config it was
// merely unable to open:
//
//  1. File does not exist — fresh install. Silently returns config.Default()
//     with a nil error: nothing was ever there to lose.
//  2. The file exists but could not be READ (permission denied, transient
//     I/O error, EBUSY, etc.) — the bytes were never even inspected, so
//     there is no way to tell whether the config is fine or broken. Returns
//     a non-nil error and config.Config{}; callers MUST abort the operation
//     (propagate the error) rather than fall back to config.Default().
//  3. The file was read successfully but its CONTENT is unusable (malformed
//     JSON, unknown fields, version mismatch, failed validation) — this is
//     the only case that resets to defaults. The bytes already read are
//     backed up to "<cfgPath>.bak.<unix-nano>" — no second read: a repeat
//     read isn't guaranteed to see the same bytes, and if the original
//     failure involved I/O flakiness a second read could fail for the same
//     reason a case-2 caller would need to abort for anyway.
//
// This is the write-path helper: callers that need graceful degradation
// instead of silent data loss use it, so a case-2 read failure can never look
// like "no existing config".
func loadConfigOrWarn(c *cobra.Command, cfgPath string) (config.Config, error) {
	data, readErr := os.ReadFile(cfgPath)
	if readErr != nil {
		if errors.Is(readErr, os.ErrNotExist) {
			return config.Default(), nil
		}
		// Case 2: the read itself failed — do not touch the file, abort.
		return config.Config{}, fmt.Errorf("config at %s could not be read (%w) — refusing to reset it; check file permissions and retry", cfgPath, readErr)
	}

	cfg, parseErr := config.LoadBytes(cfgPath, data)
	if parseErr == nil {
		return cfg, nil
	}

	// A config from a newer keylatch is not broken: resetting it would discard
	// settings this build cannot read.
	var vm *config.VersionMismatch
	if errors.As(parseErr, &vm) && vm.Newer() {
		return config.Config{}, fmt.Errorf("config at %s: %w", cfgPath, parseErr)
	}

	// Case 3: bytes were read fine, content is unusable.
	fmt.Fprintf(c.ErrOrStderr(), "Warning: existing config at %s is unusable (%v); resetting to defaults.\n", cfgPath, parseErr)
	backupPath := fmt.Sprintf("%s.bak.%d", cfgPath, time.Now().UnixNano())
	if writeErr := os.WriteFile(backupPath, data, 0o600); writeErr == nil {
		fmt.Fprintf(c.ErrOrStderr(), "Warning: backed up the unusable config to %s before overwriting it.\n", backupPath)
	} else {
		fmt.Fprintf(c.ErrOrStderr(), "Warning: could not back up the unusable config at %s (%v) — proceeding without a backup.\n", cfgPath, writeErr)
	}
	return config.Default(), nil
}

// The process lister the gateway start uses to tell a live gateway from a
// recycled process id.
var (
	setupGatewayPSRunner kexec.CommandRunner = kexec.DefaultRunner
	setupGatewayPSBin                        = kexec.Resolve("ps")
)

// setupStep3SpawnDaemon initialises and starts the gateway for the check step.
// It returns why the gateway did not start, or nil when it is running.
//
// On a resumed setup where the gateway is already running, shelling out
// to `gateway up --detach` anyway makes the child's expected "already
// running" refusal look like a setup failure. Check IsRunning ourselves
// first and present it as the success case it actually is.
//
// IsRunning alone only signal-0-probes the pid —
// if the gateway crashed and its pid got recycled by an unrelated process,
// IsRunning false-positives as "running" and setup would report a
// misleading success with no functioning gateway. Reuse the same
// resolveGatewayUpRunning/VerifyProcessIdentity best-effort check `gateway
// up --force` uses (force=true mirrors --force's stale-PID recovery
// semantics): a confirmed match or an inconclusive check both resolve to
// "skip" here (inconclusive fails safe), but a confirmed
// mismatch means the pid is stale, so setup removes it and proceeds to
// actually start the gateway instead of silently doing nothing.
func setupStep3SpawnDaemon(c *cobra.Command) error {
	fmt.Fprintln(c.OutOrStdout(), "Starting the gateway...")
	fmt.Fprintln(c.OutOrStdout())

	ctx := c.Context()
	if ctx == nil {
		ctx = context.Background()
	}

	pidPath := paths.GatewayPID(llmcontext.DefaultLookup)
	action, pid, note := resolveGatewayUpRunning(ctx, pidPath, true, setupGatewayPSRunner, setupGatewayPSBin)
	switch action {
	case gatewayUpRefuse:
		// Covers both a confirmed match (genuinely running) and an
		// inconclusive check (fail-safe) — either way the
		// correct action here is the same: skip starting a new one.
		fmt.Fprintf(c.OutOrStdout(), "  Gateway already running (pid %d) — skipping.\n", pid)
		if note != "" {
			fmt.Fprintf(c.OutOrStdout(), "  (%s)\n", note)
		}
		fmt.Fprintln(c.OutOrStdout())
		return nil
	case gatewayUpProceed:
		if note != "" {
			fmt.Fprintf(c.OutOrStdout(), "  Stale gateway pid detected: %s\n", note)
		}
	}

	self, err := os.Executable()
	if err != nil {
		self = "keylatch"
	}

	upCmd := exec.Command(self, "gateway", "up", "--detach")
	upCmd.Stdout = c.OutOrStdout()
	upCmd.Stderr = c.ErrOrStderr()
	if err := upCmd.Run(); err != nil {
		fmt.Fprintf(c.ErrOrStderr(), "  gateway up: %v\n", err)
		fmt.Fprintln(c.ErrOrStderr(), "  You can retry later with: keylatch gateway up --detach")
		fmt.Fprintln(c.OutOrStdout())
		return err
	}
	fmt.Fprintln(c.OutOrStdout(), "  Gateway ready.")

	fmt.Fprintln(c.OutOrStdout())
	return nil
}

// ensureDefaultPolicy writes the default-deny policy when the machine has
// neither a rules file nor policy documents. It reports whether it wrote one.
func ensureDefaultPolicy() (created bool, err error) {
	env := llmcontext.DefaultLookup
	policyPath, policyDir := paths.Policy(env), paths.PolicyDir(env)
	_, rulesErr := os.Stat(policyPath)
	_, docsErr := os.Stat(policyDir)
	if rulesErr == nil || docsErr == nil {
		return false, nil
	}
	if err := saveDefaultDenyPolicy(policyPath); err != nil {
		return false, err
	}
	_, err = installPolicyDocuments(policyPath, policyDir)
	return err == nil, err
}

// readLine reads a single line from stdin using the shared scanner.
// The scanner is initialised lazily on first call via sync.Once so that tests
// can replace stdinScannerFn before any readLine() call — allowing stdin
// redirection without capturing os.Stdin at package-init time.
func readLine() string {
	scannerOnce.Do(func() { sharedScanner = stdinScannerFn() })
	if sharedScanner.Scan() {
		return strings.TrimRight(sharedScanner.Text(), "\r\n")
	}
	return ""
}
