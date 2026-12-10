package cli

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/keylatch/keylatch/internal/backend"
	"github.com/keylatch/keylatch/internal/backend/dispatch"
	"github.com/keylatch/keylatch/internal/bootstrap"
	"github.com/keylatch/keylatch/internal/config"
	"github.com/keylatch/keylatch/internal/exitcode"
	"github.com/keylatch/keylatch/internal/llmcontext"
	"github.com/keylatch/keylatch/internal/onboarding"
	"github.com/keylatch/keylatch/internal/paths"
)

// The values of --vault, in the order setup offers them.
const (
	vaultKeychain  = "keychain"
	vaultOnePass   = "1password"
	vaultBitwarden = "bitwarden"
)

// vaultBackends maps each vault choice to the backend that holds its keys.
var vaultBackends = map[string]string{vaultKeychain: "keychain", vaultOnePass: "op", vaultBitwarden: "bw"}

func isVaultID(id string) bool { _, ok := vaultBackends[id]; return ok }

// vaultOfBackend returns the vault choice that a configured backend belongs
// to, or "" for a backend setup does not offer (file, a remote vault).
func vaultOfBackend(name string) string {
	for id, b := range vaultBackends {
		if b == name {
			return id
		}
	}
	return ""
}

// vaultState is what setup finds out about the three vaults on this machine.
type vaultState struct {
	// KeychainErr is why the OS keychain cannot be used here, or nil.
	KeychainErr error
	// Found and Ready say whether the op or bw command exists and is signed in.
	OPFound, OPReady, BWFound, BWReady bool
	// BWErr and OPErr say why a found tool is not ready.
	BWErr, OPErr error
}

func (s vaultState) found(id string) bool {
	switch id {
	case vaultOnePass:
		return s.OPFound
	case vaultBitwarden:
		return s.BWFound
	}
	return true
}

func (s vaultState) ready(id string) bool {
	switch id {
	case vaultKeychain:
		return s.KeychainErr == nil
	case vaultOnePass:
		return s.OPFound && s.OPReady
	}
	return s.BWFound && s.BWReady
}

// detectVaults checks the vault named by only, or all three when only is
// empty: whether the OS keychain works, and whether op or bw exists and is
// signed in. It checks nothing else, because each check can take seconds.
// Tests replace it.
var detectVaults = func(c *cobra.Command, only string) vaultState {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	var s vaultState
	if only == "" || only == vaultKeychain {
		s.KeychainErr = probeOSKeychain()
	}
	if only == "" || only == vaultOnePass {
		if _, err := exec.LookPath("op"); err == nil {
			s.OPFound = true
			s.OPErr = checkOPAuthReady(ctx, llmcontext.DefaultLookup)
			s.OPReady = s.OPErr == nil
		}
	}
	if only == "" || only == vaultBitwarden {
		if _, err := exec.LookPath("bw"); err == nil {
			s.BWFound = true
			s.BWErr = bwReady(ctx, c)
			s.BWReady = s.BWErr == nil
		}
	}
	return s
}

// bwReady checks that Bitwarden is logged in and unlocked with one read of an
// item that does not exist: the backend logs in itself where the headless
// secret files are set, and a missing item still proves the vault answers.
func bwReady(ctx context.Context, c *cobra.Command) error {
	cfg := loadCLIConfig(c)
	cfg.Backend = "bw"
	dispatch.ClearCached()
	// The probe must not leave Bitwarden as the selected store for what follows.
	defer dispatch.ClearCached()
	b, err := dispatch.Select(ctx, cfg, llmcontext.DefaultLookup)
	if err != nil {
		return err
	}
	if _, _, err = b.Get(ctx, "default/keylatch-setup-probe/probe"); err != nil && !errors.Is(err, backend.ErrNotFound) {
		return err
	}
	return nil
}

// defaultVault is what a prompt proposes and --yes takes: the vault that is
// already configured, then a password manager that is signed in, then the OS
// keychain, which needs nothing installed.
func defaultVault(s vaultState, configured string) string {
	switch {
	case configured != "":
		return configured
	case s.BWReady:
		return vaultBitwarden
	case s.OPReady:
		return vaultOnePass
	case s.KeychainErr != nil && s.BWFound:
		return vaultBitwarden
	case s.KeychainErr != nil && s.OPFound:
		return vaultOnePass
	}
	return vaultKeychain
}

// vaultOrder puts the OS keychain last when it cannot be used here (on WSL a
// keyring is usually absent), so the password managers are offered first.
func vaultOrder(choices []onboarding.Choice, s vaultState) []onboarding.Choice {
	if s.KeychainErr == nil {
		return choices
	}
	out := make([]onboarding.Choice, 0, len(choices))
	for _, ch := range choices {
		if ch.ID != vaultKeychain {
			out = append(out, ch)
		}
	}
	for _, ch := range choices {
		if ch.ID == vaultKeychain {
			out = append(out, ch)
		}
	}
	return out
}

func configuredBackend(c *cobra.Command) string {
	cfg, err := config.Load(paths.Config(llmcontext.DefaultLookup))
	if err != nil {
		return ""
	}
	return cfg.Backend
}

// observeVault is the probe for the vault step: done when a vault is
// configured and can be used. A --vault that names another vault than the
// configured one leaves the step pending, so the step runs and decides.
func observeVault(c *cobra.Command, want string) onboarding.Observation {
	name := configuredBackend(c)
	if name == "" {
		return onboarding.Observation{Status: onboarding.StatusPending}
	}
	id := vaultOfBackend(name)
	if want != "" && want != id {
		return onboarding.Observation{Status: onboarding.StatusPending}
	}
	if id == "" {
		// A backend outside the menu (the file backend an operator opted into)
		// is the operator's own choice; setup leaves it alone.
		return onboarding.Observation{Status: onboarding.StatusDone}
	}
	if cfg, err := config.Load(paths.Config(llmcontext.DefaultLookup)); err == nil && vaultChange(c, cfg, id) != "" {
		return onboarding.Observation{Status: onboarding.StatusPending}
	}
	if s := detectVaults(c, id); !s.ready(id) {
		return onboarding.Observation{Status: onboarding.StatusFailed, Err: vaultNotReady(id, s)}
	}
	return onboarding.Observation{Status: onboarding.StatusDone}
}

// vaultNotReady is the catalogue error for a vault that cannot be used now.
func vaultNotReady(id string, s vaultState) error {
	switch {
	case id == vaultKeychain:
		return onboarding.ErrKeychainUnavailable.With(s.KeychainErr)
	case !s.found(id):
		return onboarding.ErrVaultNotFound.With(fmt.Errorf("the %s command is not on PATH", vaultTool(id)))
	case id == vaultOnePass:
		return onboarding.ErrVaultLocked.With(s.OPErr)
	}
	return onboarding.ErrVaultLocked.With(s.BWErr)
}

func vaultTool(id string) string {
	if id == vaultOnePass {
		return "op"
	}
	return "bw"
}

// vaultNotes annotate the prompt with what was found on this machine.
func vaultNotes(s vaultState, advanced bool) map[string]string {
	n := map[string]string{}
	if s.KeychainErr != nil {
		n[vaultKeychain] = "Not available here: " + s.KeychainErr.Error()
	}
	for _, id := range []string{vaultOnePass, vaultBitwarden} {
		switch {
		case !s.found(id):
			n[id] = "Not found: install the " + vaultTool(id) + " command to use it."
		case !s.ready(id):
			n[id] = "Found, not signed in: setup offers to sign in."
		default:
			n[id] = "Found and signed in."
		}
	}
	if advanced {
		n[vaultKeychain] = strings.TrimSpace(n[vaultKeychain] + " Other vaults: keylatch setup vault.")
	}
	return n
}

func (r *setupRun) stepVault() error {
	configured := vaultOfBackend(configuredBackend(r.c))
	text := r.flow.Text(onboarding.StepVault)
	choice := r.o.vault
	explicit := choice != ""
	var state vaultState
	detected := false
	switch {
	case explicit:
	case r.o.interactive:
		state, detected = detectVaults(r.c, ""), true
		r.say("%s", text.Hint)
		var err error
		text.Choices = vaultOrder(text.Choices, state)
		if choice, err = r.choose(text, defaultVault(state, configured), vaultNotes(state, r.o.advanced)); err != nil {
			return err
		}
	case configured != "":
		choice = configured
	case r.o.yes:
		// Nobody is here to say which vault to trust, so the one that needs
		// nothing installed is the one setup takes.
		choice = vaultKeychain
	default:
		return onboarding.ErrInputRequired
	}
	if !detected {
		state = detectVaults(r.c, choice)
	}
	if err := r.guardVaultChange(choice); err != nil {
		return err
	}
	if err := r.ensureVaultReady(choice, state); err != nil {
		return err
	}
	if r.o.interactive && !explicit && configured != "" && configured != choice {
		r.say("Switching from %s to %s: items stored under %s will not be visible under %s, and nothing is moved.", configured, choice, configured, choice)
		ok, err := r.confirm("Switch anyway?")
		if err != nil {
			return err
		}
		if !ok {
			return onboarding.ErrVaultSetupFailed.With(errors.New("the switch was declined"))
		}
	}
	backendName := vaultBackends[choice]
	plan, err := bootstrap.Run(r.ctx(), bootstrap.Options{
		Backend:         backendName,
		Env:             llmcontext.DefaultLookup,
		InsecureFileKEK: insecureFileKEKAllowed(),
		Passphrase:      r.passphraseOption(),
	})
	if err != nil {
		if choice == vaultKeychain {
			return onboarding.ErrKeychainUnavailable.With(err)
		}
		return onboarding.ErrVaultSetupFailed.With(err)
	}
	r.result.Warnings = append(r.result.Warnings, plan.Warnings...)
	for _, w := range plan.Warnings {
		r.say("warning: %s", w)
	}
	if err := r.saveVaultOptions(backendName); err != nil {
		return err
	}
	// The configuration changed: a store chosen from the old one must not be reused.
	dispatch.ClearCached()
	switch created, err := ensureDefaultPolicy(); {
	case err != nil:
		return onboarding.ErrVaultSetupFailed.With(fmt.Errorf("write the default policy: %w", err))
	case created:
		r.result.Policy = "created"
	default:
		r.result.Policy = "kept"
	}
	r.result.Vault = choice
	r.flow.Record(onboarding.StepVault, onboarding.Observation{Status: onboarding.StatusDone})
	r.say("%s", text.Done)
	return nil
}

// passphraseOption lets a person choose a passphrase when no keyring can hold
// the vault key; a run that never prompts has no terminal for it.
func (r *setupRun) passphraseOption() func() ([]byte, error) {
	if !r.o.interactive {
		return nil
	}
	return vaultPassphraseOption()
}

// saveVaultOptions stores --server, --organization-id and --namespace.
func (r *setupRun) saveVaultOptions(backendName string) error {
	f := r.c.Flags()
	server, _ := f.GetString("server")
	org, _ := f.GetString("organization-id")
	ns, _ := f.GetStringArray("namespace")
	namespace, mapping, err := splitNamespaceFlags(ns)
	if err != nil {
		return onboarding.ErrSetupFlag.With(err)
	}
	if backendName != "bw" && (server != "" || org != "" || len(mapping) > 0) {
		return onboarding.ErrSetupFlag.With(errors.New("--server, --organization-id and --namespace <namespace>=<collection> apply to bitwarden only"))
	}
	if err := applySetupOptions(r.c, backendName, server, org, namespace, mapping); err != nil {
		return onboarding.ErrConfigUnreadable.With(err)
	}
	return nil
}

// ensureVaultReady checks that the chosen vault can be used, and for a
// password manager that is not signed in offers to sign in.
func (r *setupRun) ensureVaultReady(id string, s vaultState) error {
	if s.ready(id) {
		return nil
	}
	if id == vaultKeychain || !s.found(id) || !r.o.interactive {
		return vaultNotReady(id, s)
	}
	ok, err := r.confirm(fmt.Sprintf("You are not signed in to %s. Sign in now?", vaultLabel(id)))
	if err != nil {
		return err
	}
	if !ok {
		return vaultNotReady(id, s)
	}
	if id == vaultBitwarden {
		if err := setupUnlockBW(r.c, r.ctx(), llmcontext.DefaultLookup); err != nil {
			return onboarding.ErrVaultLocked.With(err)
		}
		return nil
	}
	if err := delegate(r.c, newOPSigninCmd(), nil); err != nil {
		return onboarding.ErrVaultLocked.With(err)
	}
	if err := checkOPAuthReady(r.ctx(), llmcontext.DefaultLookup); err != nil {
		return onboarding.ErrVaultLocked.With(err)
	}
	return nil
}

func vaultLabel(id string) string {
	for _, ch := range onboarding.VaultChoices() {
		if ch.ID == id {
			return ch.Label
		}
	}
	return id
}

// guardVaultChange stops a run that never prompts from changing the vault, the
// Bitwarden server or the organization of a machine that is already set up.
// A person at a terminal confirms such a change at the prompt; an AI session
// never makes it, and anything else must say so with --force.
func (r *setupRun) guardVaultChange(choice string) error {
	if r.o.interactive {
		return nil
	}
	cfg, err := config.Load(paths.Config(llmcontext.DefaultLookup))
	if err != nil || cfg.Backend == "" {
		return nil
	}
	what := vaultChange(r.c, cfg, choice)
	if what == "" {
		return nil
	}
	if llmcontext.IsLLMSession(llmcontext.DefaultLookup) {
		return withExitCode(exitcode.SecurityBlock, onboarding.ErrVaultChangeBlocked.With(errors.New("the change "+what)))
	}
	if !r.o.force {
		return onboarding.ErrVaultChangeForce.With(errors.New("the change " + what))
	}
	r.say("Changing the vault %s: items stored under the old one are not moved.", what)
	return nil
}

// vaultChange says how choosing the vault (and the Bitwarden server and
// organization the flags give) would change the machine's configuration, or ""
// when it would not.
func vaultChange(c *cobra.Command, cfg config.Config, choice string) string {
	if cfg.Backend == "" {
		return ""
	}
	want := vaultBackends[choice]
	server, _ := c.Flags().GetString("server")
	org, _ := c.Flags().GetString("organization-id")
	switch {
	case cfg.Backend != want:
		old := vaultOfBackend(cfg.Backend)
		if old == "" {
			old = cfg.Backend
		}
		return "from " + old + " to " + choice
	case want == "bw" && cfg.BW != nil && server != "" && server != cfg.BW.Server:
		return "to another Bitwarden server"
	case want == "bw" && cfg.BW != nil && org != "" && org != cfg.BW.OrganizationID:
		return "to another Bitwarden organization"
	}
	return ""
}
