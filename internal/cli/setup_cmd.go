package cli

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/keylatch/keylatch/internal/backend"
	"github.com/keylatch/keylatch/internal/backend/bw"
	"github.com/keylatch/keylatch/internal/backend/dispatch"
	"github.com/keylatch/keylatch/internal/bootstrap"
	"github.com/keylatch/keylatch/internal/config"
	"github.com/keylatch/keylatch/internal/doctor"
	kexec "github.com/keylatch/keylatch/internal/exec"
	"github.com/keylatch/keylatch/internal/exitcode"
	"github.com/keylatch/keylatch/internal/guard"
	"github.com/keylatch/keylatch/internal/llmcontext"
	"github.com/keylatch/keylatch/internal/paths"
	"github.com/keylatch/keylatch/internal/registry"
	klruntime "github.com/keylatch/keylatch/internal/runtime"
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

// validURISegment matches safe path segments in provider-ref URIs.
// Only alphanumeric characters, underscores, hyphens, and dots are permitted.
// Forward-slashes are NOT allowed here — each segment is validated individually.
//
// It sanitizes op:// (and other scheme) path segments before exec.
var validURISegment = regexp.MustCompile(`^[A-Za-z0-9_\-\.]+$`)

// setupHeadlessResult is written to stderr as JSON when --headless is used.
type setupHeadlessResult struct {
	OK       bool                `json:"ok"`
	Backend  string              `json:"backend,omitempty"`
	Policy   string              `json:"policy,omitempty"`
	Doctor   *setupDoctorSummary `json:"doctor,omitempty"`
	Warnings []string            `json:"warnings,omitempty"`
	Error    string              `json:"error,omitempty"`
}

// setupDoctorSummary is the doctor verdict setup ends with.
type setupDoctorSummary struct {
	OK   bool `json:"ok"`
	Fail int  `json:"fail"`
	Warn int  `json:"warn"`
}

// setupSecurityBlockMessage builds the stderr message printed when
// interactive setup refuses to run because llmcontext.IsLLMSession detected
// an AI session. It names the concrete triggering signal(s) instead of
// a generic refusal, so a human in an editor-integrated terminal can tell
// what to unset — without weakening the guard itself (no override flag).
func setupSecurityBlockMessage(env llmcontext.Lookup) string {
	var b strings.Builder
	b.WriteString("Error: setup must be run interactively — not inside an AI session.\n")

	if reasons := llmcontext.Reasons(env); len(reasons) > 0 {
		fmt.Fprintf(&b, "  blocked: agent session signals: %s.\n", strings.Join(reasons, ", "))
	}
	b.WriteString("  Run setup yourself in a terminal outside the agent, or use --headless for automation.\n")
	return b.String()
}

// probeOSKeychain reports why the OS keychain cannot be used in this session, or nil.
func probeOSKeychain() error {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	return bootstrap.ProbeOSKeychain(ctx)
}

// recommendedBackend returns the backend setup proposes and a short
// description. It prefers a password manager that is already installed
// (Bitwarden, then 1Password), then this computer's OS keychain when it is
// reachable. When nothing qualifies the name is empty and the description is
// the reason the OS keychain is unavailable: setup never picks a backend the
// user did not name, and never recommends file.
func recommendedBackend(lookPath func(string) (string, error), probe func() error) (name, desc string) {
	if _, err := lookPath("bw"); err == nil {
		return "bw", "Bitwarden CLI (detected)"
	}
	if _, err := lookPath("op"); err == nil {
		return "op", "1Password CLI (detected)"
	}
	if err := probe(); err != nil {
		return "", err.Error()
	}
	return "keychain", "OS keychain (no password manager found)"
}

// errNoBackendChosen names the backends a setup run can connect.
func errNoBackendChosen() error {
	return fmt.Errorf("no backend chosen: pass --backend with one of: %s", strings.Join(backend.SelectableManagers(), ", "))
}

// newSetupCmd returns the `keylatch setup` wizard command.
// The setup wizard uses five named steps with [N/5] progress output.
// Automation flags keep setup deterministic for CI and scripts.
func newSetupCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "setup",
		Args:  cobra.NoArgs,
		Short: "Interactive first-run wizard: configure backend, connect a provider, start daemon",
		Long: `setup walks you through the entire keylatch configuration in five steps:

  [1/5] Detect platform       — detect OS, recommend the best secret backend
  [2/5] Backend setup         — confirm and configure the credential backend
  [3/5] Start gateway         — initialise and start the local gateway
  [4/5] Connect provider      — connect your first API key provider
  [5/5] Open UI (optional)    — launch the browser UI

After step 4 setup offers the system broker, the recommended configuration: it
moves your keys out of your own account. The default answer is Yes. It needs
sudo (and systemd on Linux) or, on Windows, an administrator prompt; where that
is missing, setup prints the command to run later and continues. --broker=yes
installs without asking, --broker=no skips, --broker=auto (the default) asks a
person and otherwise prints the command (only when --broker is given). A closed
input counts as No, and a keylatch binary that other users can change is never
run with more rights (the binary and every directory above it must belong to
the administrator). sudo always asks for your password, so --broker=yes needs a
terminal and refuses to run from an AI session; it cannot be combined with
--headless.

Non-interactive / headless usage:

  keylatch setup --headless --backend=bw
  keylatch setup --headless --backend=op --config=./keylatch.yaml

Advanced mode (all backend options):

  keylatch setup --advanced

Exit codes:
  0  success
  1  user error (missing required field, invalid input)
  2  security block (LLM session detected)
  5  operation failed (backend error)`,
		RunE: func(c *cobra.Command, _ []string) error {
			ctx := c.Context()

			headless, _ := c.Flags().GetBool("headless")
			nonInteractive, _ := c.Flags().GetBool("non-interactive")
			fromEnv, _ := c.Flags().GetBool("from-env")
			stdinFields, _ := c.Flags().GetStringArray("stdin-field")
			advanced, _ := c.Flags().GetBool("advanced")
			noDaemonStart, _ := c.Flags().GetBool("no-daemon-start")
			_ = advanced      // consumed below in interactive mode
			_ = noDaemonStart // consumed in step 3

			// In headless mode, suppress all stdout output; only JSON to stderr.
			// In non-interactive mode, do not prompt — fail if required data is missing.
			isNonInteractive := headless || nonInteractive || fromEnv || len(stdinFields) > 0

			// LLM session guard: interactive setup must not run inside an AI session.
			// Headless/non-interactive modes are explicitly allowed.
			if !isNonInteractive && llmcontext.IsLLMSession(llmcontext.DefaultLookup) {
				fmt.Fprint(c.ErrOrStderr(), setupSecurityBlockMessage(llmcontext.DefaultLookup))
				os.Exit(exitcode.SecurityBlock)
				return nil
			}

			// Headless mode: parse --backend, run bootstrap, emit JSON to stderr, exit.
			if headless {
				return runSetupHeadless(c, ctx)
			}

			force, _ := c.Flags().GetBool("force")

			// Detect existing config. Non-interactive callers keep the old
			// idempotent behavior, but interactive setup must be resumable:
			// a config file alone does not mean onboarding is complete.
			cfgPath := paths.Config(llmcontext.DefaultLookup)
			if !force {
				if cfg, err := config.Load(cfgPath); err == nil && cfg.Backend != "" {
					if isNonInteractive {
						// Non-interactive: idempotent OK — already configured.
						fmt.Fprintln(c.ErrOrStderr(), `{"ok":true,"note":"already configured"}`)
						return setupStepBroker(c, false)
					}
					fmt.Fprintf(c.OutOrStdout(), "Existing Keylatch config found (backend=%s). Continuing setup to verify and repair onboarding.\n\n", cfg.Backend)
				}
			}

			// Non-interactive: require --backend flag; skip prompts.
			var backend string
			var err error
			if isNonInteractive {
				backend, _ = c.Flags().GetString("backend")
				if backend == "" {
					// Try from-env.
					if fromEnv {
						backend = os.Getenv("KEYLATCH_BACKEND")
					}
				}
				// Parse stdin-fields for any future use.
				if _, fieldErr := ResolveStdinFields(stdinFields); fieldErr != nil {
					fmt.Fprintf(c.ErrOrStderr(), "Error: %v\n", fieldErr)
					os.Exit(exitcode.UserError)
					return nil
				}
				if backend == "" {
					fmt.Fprintln(c.ErrOrStderr(), "Error: --non-interactive requires --backend or KEYLATCH_BACKEND env var.")
					os.Exit(exitcode.UserError)
					return nil
				}
			} else {
				// Print welcome banner.
				fmt.Fprintln(c.OutOrStdout(), "Welcome to Keylatch.")
				fmt.Fprintln(c.OutOrStdout(), "Keylatch keeps your API keys out of AI tools and lets you audit what was used.")
				fmt.Fprintln(c.OutOrStdout())

				// Top-level branch: local AEAD storage or external provider reference?
				branch, branchErr := setupPromptStorageBranch(c)
				if branchErr != nil {
					return branchErr
				}

				if branch == "reference" {
					if err := setupRunReferenceBranch(c, ctx); err != nil {
						return err
					}
					return setupStepBroker(c, true)
				}

				// local branch: existing 5-step wizard.

				// Step 1: Detect platform.
				backend, err = setupStep1DetectPlatform(c, advanced)
				if err != nil {
					return err
				}

				// Step 2: Backend setup — confirm + bootstrap.
				_, err = setupStep2BackendSetup(c, ctx, backend)
				if err != nil {
					return err
				}

				// Step 2b: Operating mode choice.
				setupStepModeChoice(c, advanced)

				// Step 3: Initialise and start gateway.
				if !noDaemonStart {
					setupStep3SpawnDaemon(c)
				}

				// Step 4: Connect provider.
				setupStep4ConnectProvider(c)

				// Offer the system broker before the closing summary.
				if err := setupStepBroker(c, true); err != nil {
					return err
				}

				// Step 5: Open browser UI (optional).
				setupStep5OpenApp(c)

				return nil
			}

			// Run bootstrap with the chosen backend (non-interactive path:
			// no passphrase prompt).
			plan, err := bootstrap.Run(ctx, bootstrap.Options{
				DryRun:          false,
				Backend:         backend,
				Env:             llmcontext.DefaultLookup,
				InsecureFileKEK: insecureFileKEKAllowed(),
			})
			if err != nil {
				fmt.Fprintf(c.ErrOrStderr(), "bootstrap: %v\n", err)
				os.Exit(exitcode.OperationFailed)
				return nil
			}
			for _, w := range plan.Warnings {
				fmt.Fprintf(c.ErrOrStderr(), "warning: %s\n", w)
			}

			return setupStepBroker(c, false)
		},
	}
	cmd.Flags().Bool("force", false, "re-run setup even if already configured")
	cmd.Flags().String("backend", "", "manager to connect: op or bw (required with --headless)")
	cmd.Flags().String("broker", setupBrokerAuto, "install the system broker: auto (ask; without a prompt, print the command), yes or no")
	cmd.PreRunE = validateSetupBrokerFlag
	cmd.Flags().Bool("headless", false, "headless mode: no prompts, JSON result on stderr, deterministic exit codes")
	cmd.Flags().Bool("non-interactive", false, "fail instead of prompting when required fields are missing")
	cmd.Flags().Bool("from-env", false, "read field values from KEYLATCH_<FIELD_NAME> environment variables")
	cmd.Flags().StringArray("stdin-field", nil, "supply a field value as key=value (may be repeated)")
	cmd.Flags().Bool("advanced", false, "show all backend options and advanced configuration (audit dir, signing key, ports)")
	cmd.Flags().Bool("no-daemon-start", false, "skip gateway start in step 3 (useful in CI or restricted environments)")
	cmd.Flags().String("config", "", "path to keylatch.yaml config file")
	cmd.Flags().String("server", "", "Bitwarden server URL for a self-hosted or Vaultwarden server (bw backend, https only)")
	cmd.Flags().String("organization-id", "", "Bitwarden organization ID (bw backend)")
	cmd.Flags().StringArray("namespace", nil, "default vault namespace, or <namespace>=<collection> to place that namespace's items in a Bitwarden organization collection (bw backend; repeatable)")
	return cmd
}

// runSetupHeadless runs setup in headless mode: accepts --backend, no prompts,
// writes JSON result to stderr, returns deterministic exit codes.
// §2.4 headless submode.
func runSetupHeadless(c *cobra.Command, ctx context.Context) error {
	selectedBackend, _ := c.Flags().GetString("backend")
	if canonical, ok := backend.CanonicalName(selectedBackend); ok {
		selectedBackend = canonical
	}

	write := func(res setupHeadlessResult) {
		b, _ := json.Marshal(res)
		fmt.Fprintln(c.ErrOrStderr(), string(b))
	}
	fail := func(code int, msg string) error {
		write(setupHeadlessResult{Backend: selectedBackend, Error: msg})
		os.Exit(code)
		return nil
	}

	if selectedBackend == "" {
		return fail(exitcode.UserError, errNoBackendChosen().Error())
	}

	server, _ := c.Flags().GetString("server")
	if server != "" && selectedBackend != "bw" {
		return fail(exitcode.UserError, "--server applies to the bw backend only")
	}
	orgID, _ := c.Flags().GetString("organization-id")
	if orgID != "" && selectedBackend != "bw" {
		return fail(exitcode.UserError, "--organization-id applies to the bw backend only")
	}
	if server != "" && !strings.HasPrefix(server, "https://") {
		return fail(exitcode.UserError, "--server must be an https:// URL")
	}

	plan, err := bootstrap.Run(ctx, bootstrap.Options{
		DryRun:          false,
		Backend:         selectedBackend,
		Env:             llmcontext.DefaultLookup,
		InsecureFileKEK: insecureFileKEKAllowed(),
	})
	if err != nil {
		return fail(exitcode.OperationFailed, err.Error())
	}

	namespaceFlags, _ := c.Flags().GetStringArray("namespace")
	namespace, mapping, err := splitNamespaceFlags(namespaceFlags)
	if err != nil {
		return fail(exitcode.UserError, err.Error())
	}
	if len(mapping) > 0 && selectedBackend != "bw" {
		return fail(exitcode.UserError, "--namespace <namespace>=<collection> applies to the bw backend only")
	}
	if len(mapping) > 0 && orgID == "" {
		return fail(exitcode.UserError, "--namespace <namespace>=<collection> needs --organization-id")
	}
	if err := applySetupOptions(c, selectedBackend, server, orgID, namespace, mapping); err != nil {
		return fail(exitcode.OperationFailed, err.Error())
	}

	res := setupHeadlessResult{OK: true, Backend: selectedBackend, Warnings: plan.Warnings}
	switch created, err := ensureDefaultPolicy(); {
	case err != nil:
		return fail(exitcode.OperationFailed, "write default policy: "+err.Error())
	case created:
		res.Policy = "created"
	default:
		res.Policy = "kept"
	}

	report, err := doctor.Run(ctx, doctor.Options{Env: llmcontext.DefaultLookup, Verbose: true})
	if err != nil {
		return fail(exitcode.OperationFailed, "doctor: "+err.Error())
	}
	sum := &setupDoctorSummary{OK: report.OverallOK}
	for _, s := range report.Checks {
		switch {
		case s.Skipped:
		case !s.OK:
			sum.Fail++
		case s.Warn:
			sum.Warn++
		}
	}
	res.Doctor = sum
	write(res)
	return nil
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

// applySetupOptions stores the options a headless setup was given: the vault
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

// setupStep1DetectPlatform handles [1/5] — detect OS and recommend the best backend.
// Returns the recommended backend slug.
//
// On resume (an existing config already names a backend), the OS
// recommendation is not returned here — recommending a different backend
// than what's configured is exactly what lets Enter-through resume silently
// switch backends and orphan stored secrets. The OS recommendation is only
// for fresh installs; setupStep2BackendSetup independently re-checks the
// configured backend and gates any switch behind an explicit confirmation.
func setupStep1DetectPlatform(c *cobra.Command, advanced bool) (string, error) {
	fmt.Fprintln(c.OutOrStdout(), "[1/5] Detecting platform...")
	fmt.Fprintln(c.OutOrStdout())

	goos := runtime.GOOS
	fmt.Fprintf(c.OutOrStdout(), "  Platform: %s\n", goos)

	cfgPath := paths.Config(llmcontext.DefaultLookup)
	configuredBackend, err := loadConfiguredBackend(c, cfgPath)
	if err != nil {
		return "", err
	}
	if configuredBackend != "" {
		fmt.Fprintf(c.OutOrStdout(), "  Configured backend: %s (from existing config)\n", configuredBackend)
		fmt.Fprintln(c.OutOrStdout())
		return configuredBackend, nil
	}

	recommended, recDesc := recommendedBackend(exec.LookPath, probeOSKeychain)
	if recommended == "" {
		fmt.Fprintf(c.OutOrStdout(), "  No 1Password or Bitwarden CLI found, and the OS keychain is unavailable: %s\n  Backends: %s (pass --backend).\n", recDesc, strings.Join(backend.SelectableManagers(), ", "))
	} else {
		fmt.Fprintf(c.OutOrStdout(), "  Recommended backend: %s (%s)\n", recommended, recDesc)
	}
	fmt.Fprintln(c.OutOrStdout())

	return recommended, nil
}

// setupStep2BackendSetup handles [2/5] — confirm backend and run bootstrap.
// Takes the recommended backend from step 1; returns the chosen backend.
//
// An existing config with a backend already set means secrets may
// already be stored under that backend. On resume, this defaults the prompt
// to *keeping* the configured backend rather than the OS recommendation,
// and requires a typed "switch" confirmation before actually persisting a
// different backend — Enter-through resume must never silently orphan
// stored secrets.
func setupStep2BackendSetup(c *cobra.Command, ctx context.Context, recommended string) (string, error) {
	fmt.Fprintln(c.OutOrStdout(), "[2/5] Backend setup...")
	fmt.Fprintln(c.OutOrStdout())

	advanced, _ := c.Flags().GetBool("advanced")
	flagBackend, _ := c.Flags().GetString("backend")

	cfgPath := paths.Config(llmcontext.DefaultLookup)
	configuredBackend, err := loadConfiguredBackend(c, cfgPath)
	if err != nil {
		return "", err
	}

	chosen := recommended
	// explicitFlagOverride: --backend is an unambiguous, deliberate choice
	// (not an accidental Enter-through) — it bypasses the switch
	// confirmation below, matching prior behavior for non-interactive/CI
	// callers that already pass --backend explicitly.
	explicitFlagOverride := flagBackend != ""

	switch {
	case explicitFlagOverride:
		chosen = flagBackend
		fmt.Fprintf(c.OutOrStdout(), "  Using --backend=%s\n", chosen)
	case advanced:
		chosen = setupPromptAdvancedBackend(c, recommended)
	case configuredBackend != "":
		// Resume: default to *keeping* the configured backend, not the OS
		// recommendation.
		fmt.Fprintf(c.OutOrStdout(), "  Keep current backend [%s]? (Y/n): ", configuredBackend)
		ans := strings.ToLower(strings.TrimSpace(readLine()))
		if ans == "n" || ans == "no" {
			chosen = setupPromptBasicBackend(c, configuredBackend)
		} else {
			chosen = configuredBackend
		}
	case recommended == "":
		chosen = setupPromptBasicBackend(c, "")
	default:
		// Fresh install: prompt "Use recommended backend? (Y/n)".
		fmt.Fprintf(c.OutOrStdout(), "  Use recommended backend [%s]? (Y/n): ", recommended)
		ans := strings.ToLower(strings.TrimSpace(readLine()))
		if ans == "n" || ans == "no" {
			chosen = setupPromptBasicBackend(c, recommended)
		}
	}

	if chosen == "" {
		return "", fmt.Errorf("no password manager chosen: run setup again and pick one of: %s", strings.Join(backend.SelectableManagers(), ", "))
	}
	canonical, ok := backend.CanonicalName(chosen)
	if !ok {
		return "", fmt.Errorf("unknown backend %q (valid: %s)", chosen, strings.Join(backend.KnownCanonicalNames(), ", "))
	}
	chosen = canonical

	// Switching away from the configured backend orphans whatever is
	// already stored under it (nothing migrates). Require an explicit typed
	// confirmation before persisting the switch — anything else keeps the
	// configured backend.
	if !explicitFlagOverride && configuredBackend != "" && chosen != configuredBackend {
		fmt.Fprintln(c.OutOrStdout())
		fmt.Fprintf(c.OutOrStdout(), "  WARNING: switching backend from %q to %q.\n", configuredBackend, chosen)
		fmt.Fprintf(c.OutOrStdout(), "  Secrets stored under %q will NOT be visible under %q — nothing is migrated.\n", configuredBackend, chosen)
		fmt.Fprintf(c.OutOrStdout(), "  Type \"switch\" to confirm, or anything else to keep %q: ", configuredBackend)
		confirm := strings.ToLower(strings.TrimSpace(readLine()))
		if confirm != "switch" {
			fmt.Fprintf(c.OutOrStdout(), "  Keeping current backend %q.\n\n", configuredBackend)
			chosen = configuredBackend
		}
	}

	fmt.Fprintf(c.OutOrStdout(), "  Configuring backend %q...\n", chosen)

	plan, err := bootstrap.Run(ctx, bootstrap.Options{
		DryRun:          false,
		Backend:         chosen,
		Env:             llmcontext.DefaultLookup,
		InsecureFileKEK: insecureFileKEKAllowed(),
		Passphrase:      vaultPassphraseOption(),
	})
	if err != nil {
		fmt.Fprintf(c.ErrOrStderr(), "  bootstrap: %v\n", err)
		return "", fmt.Errorf("bootstrap failed: %w", err)
	}
	for _, w := range plan.Warnings {
		fmt.Fprintf(c.ErrOrStderr(), "  warning: %s\n", w)
	}

	// Bitwarden backend requires an unlocked vault before secrets can be
	// stored. Without this, step 4 (connect provider) fails with a
	// confusing decode error instead of a clear unlock prompt. Only runs
	// when bw is newly chosen (fresh install or an explicit switch) — a
	// resume that keeps an already-configured bw backend unchanged must not
	// introduce a new prompt (matches the keep-current resume contract).
	if chosen == "bw" && chosen != configuredBackend {
		fmt.Fprintln(c.OutOrStdout(), "  Bitwarden vault must be unlocked to store credentials.")
		if unlockErr := setupUnlockBW(c, ctx, llmcontext.DefaultLookup); unlockErr != nil {
			fmt.Fprintf(c.ErrOrStderr(), "  Error: %v\n", unlockErr)
			fmt.Fprintln(c.ErrOrStderr(), "  Bitwarden vault could not be unlocked in this terminal.")
			return "", fmt.Errorf("bw unlock: %w", unlockErr)
		}
	}

	// 1Password backend requires an authenticated session (service-account
	// token, or a prior `op signin`/biometric unlock) before secrets can be
	// stored. keylatch cannot safely automate op's signin flow — it varies
	// by account setup (browser, biometric, device auth) — so this only
	// checks readiness and warns rather than attempting to drive it. Only
	// runs when op is newly chosen (see bw comment above for why resume
	// with an unchanged backend must not introduce a new prompt).
	if chosen == "op" && chosen != configuredBackend {
		if authErr := checkOPAuthReady(ctx, llmcontext.DefaultLookup); authErr != nil {
			fmt.Fprintf(c.ErrOrStderr(), "  Warning: 1Password is not signed in (%v).\n", authErr)
			fmt.Fprintln(c.ErrOrStderr(), "  Run `op signin` (or set OP_SERVICE_ACCOUNT_TOKEN) before connecting a")
			fmt.Fprintln(c.ErrOrStderr(), "  provider, or step 4 below will fail.")
			// Proceed with op anyway: the user may complete signin before step 4.
		}
	}

	if err := persistSetupBackend(c, chosen); err != nil {
		return "", err
	}

	fmt.Fprintf(c.OutOrStdout(), "  Backend %q configured.\n\n", chosen)
	return chosen, nil
}

// setupUnlockBW prompts for the Bitwarden master password on the terminal,
// unlocks the vault, and caches the resulting session token so subsequent
// keylatch commands (including step 4's `connect`) pick it up automatically.
// Mirrors `keylatch setup vault bitwarden` (internal/cli/bw_cmds.go) but returns a plain
// error for setup's own fallback-to-file handling instead of an exit-code
// string, since setup already guarantees an interactive, non-LLM session.
func setupUnlockBW(c *cobra.Command, ctx context.Context, env llmcontext.Lookup) error {
	cfg := loadCLIConfig(c)
	cfg.Backend = "bw"
	dispatch.ClearCached()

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

func persistSetupBackend(c *cobra.Command, chosen string) error {
	cfgPath := paths.Config(llmcontext.DefaultLookup)
	cfg, err := loadConfigOrWarn(c, cfgPath)
	if err != nil {
		return err
	}
	cfg.Backend = chosen
	if saveErr := config.Save(cfgPath, cfg); saveErr != nil {
		return fmt.Errorf("persist backend %q: %w", chosen, saveErr)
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
// This is the write-path helper (persist*/setupStep* call sites that need
// graceful degradation instead of silent data loss). setupStep1DetectPlatform
// and setupStep2BackendSetup's resume detection use the same classification
// via loadConfiguredBackend so a case-2 read failure can't silently look
// like "no existing config" and skip the switch-confirmation gate.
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

// loadConfiguredBackend inspects cfgPath for an existing backend selection,
// using the same three-way classification as loadConfigOrWarn (review
// so a permission/IO read failure can't silently look like
// "no existing config" and let a resume skip the switch-confirmation gate:
//
//  1. Not exist → ("", nil): fresh install, no configured backend.
//  2. Read/IO error → ("", err): the caller must abort. Silently treating
//     this as "no config" would let a resume that genuinely has a
//     configured backend skip the confirmation entirely.
//  3. Content unusable (parse/version/validation error) → ("", nil), but
//     prints the same "existing config is unusable" warning
//     loadConfigOrWarn prints, at prompt time — so the user sees this is a
//     broken existing install, not a fresh one, before being asked to pick
//     a backend. This function does not itself back up or reset the file:
//     that happens exactly once, later, inside loadConfigOrWarn when the
//     chosen backend is actually persisted.
func loadConfiguredBackend(c *cobra.Command, cfgPath string) (string, error) {
	data, readErr := os.ReadFile(cfgPath)
	if readErr != nil {
		if errors.Is(readErr, os.ErrNotExist) {
			return "", nil
		}
		return "", fmt.Errorf("config at %s could not be read (%w) — refusing to continue setup; check file permissions and retry", cfgPath, readErr)
	}

	cfg, parseErr := config.LoadBytes(cfgPath, data)
	if parseErr != nil {
		fmt.Fprintf(c.ErrOrStderr(), "Warning: existing config at %s is unusable (%v); treating this as a fresh install for backend selection — it will be reset to defaults once setup finishes.\n", cfgPath, parseErr)
		return "", nil
	}
	return cfg.Backend, nil
}

// setupPromptBasicBackend shows the supported password managers. An empty
// recommended means there is no default: Enter picks nothing.
func setupPromptBasicBackend(c *cobra.Command, recommended string) string {
	fmt.Fprintln(c.OutOrStdout(), "  Which password manager do you want to connect?")
	fmt.Fprintln(c.OutOrStdout(), "    1) 1Password (1password-cli required, "+detectCLI("op")+")")
	fmt.Fprintln(c.OutOrStdout(), "    2) Bitwarden (bitwarden-cli required, "+detectCLI("bw")+")")
	keychainLine := "    3) OS keychain on this computer (preview)"
	if err := probeOSKeychain(); err != nil {
		keychainLine += " - unavailable here: " + err.Error()
	}
	fmt.Fprintln(c.OutOrStdout(), keychainLine)
	fmt.Fprintln(c.OutOrStdout())

	defaultChoice := map[string]string{"op": "1", "bw": "2", "keychain": "3"}[recommended]
	if defaultChoice != "" {
		fmt.Fprintf(c.OutOrStdout(), "  Choose [%s]: ", defaultChoice)
	} else {
		fmt.Fprint(c.OutOrStdout(), "  Choose: ")
	}

	choice := readLine()
	if choice == "" {
		choice = defaultChoice
	}

	switch choice {
	case "1":
		return "op"
	case "2":
		return "bw"
	case "3":
		return "keychain"
	default:
		fmt.Fprintln(c.OutOrStdout(), "  No backend chosen.")
		return ""
	}
}

// setupPromptAdvancedBackend shows all available backend options (--advanced mode).
func setupPromptAdvancedBackend(c *cobra.Command, recommended string) string {
	fmt.Fprintln(c.OutOrStdout(), "  Advanced backend options:")
	fmt.Fprintln(c.OutOrStdout(), "    (op and bw are supported; keychain and file are preview; the others need KEYLATCH_ALLOW_UNSUPPORTED_BACKEND)")
	fmt.Fprintln(c.OutOrStdout(), "    2)  keychain        — this computer's OS keychain (preview)")
	fmt.Fprintln(c.OutOrStdout(), "    3)  op              — 1Password CLI")
	fmt.Fprintln(c.OutOrStdout(), "    4)  bw              — Bitwarden CLI")
	fmt.Fprintln(c.OutOrStdout(), "    5)  vault           — HashiCorp Vault (credential storage — not `keylatch setup vault`, which is root-of-trust key-wrapping)")
	fmt.Fprintln(c.OutOrStdout(), "    6)  aws-sm          — AWS Secrets Manager")
	fmt.Fprintln(c.OutOrStdout(), "    7)  gcp-sm          — GCP Secret Manager")
	fmt.Fprintln(c.OutOrStdout(), "    8)  azure-kv        — Azure Key Vault")
	fmt.Fprintln(c.OutOrStdout(), "    9)  doppler         — Doppler secrets manager")
	fmt.Fprintln(c.OutOrStdout(), "    10) infisical       — Infisical")
	fmt.Fprintln(c.OutOrStdout(), "    11) op-connect      — 1Password Connect")
	fmt.Fprintln(c.OutOrStdout(), "    12) bws             — Bitwarden Secrets Manager (read-only)")
	fmt.Fprintln(c.OutOrStdout(), "    13) sops            — SOPS file encrypted to age (read-only)")
	fmt.Fprintln(c.OutOrStdout(), "    14) file            — Keylatch's own encrypted files (not recommended: keylatch holds the secrets)")
	fmt.Fprintln(c.OutOrStdout())

	// Advanced port, audit, and key configuration are owned by dedicated
	// commands once setup has created the baseline config.

	advancedMap := map[string]string{
		"2": "keychain", "3": "op", "4": "bw",
		"5": "vault", "6": "aws-sm", "7": "gcp-sm",
		"8": "azure-kv", "9": "doppler", "10": "infisical",
		"11": "op-connect", "12": "bws", "13": "sops",
		"14": "file",
	}
	fmt.Fprintf(c.OutOrStdout(), "  Choose backend [recommended: %s, enter number]: ", recommended)
	choice := strings.TrimSpace(readLine())
	chosen, ok := advancedMap[choice]
	if !ok {
		fmt.Fprintf(c.OutOrStdout(), "  Using recommended backend %q.\n", recommended)
		return recommended
	}

	canonical, ok := backend.CanonicalName(chosen)
	if !ok {
		fmt.Fprintf(c.ErrOrStderr(), "  Error: backend %q is not available in this build.\n", chosen)
		fmt.Fprintf(c.OutOrStdout(), "  Using recommended backend %q.\n", recommended)
		return recommended
	}

	return canonical
}

// setupStepModeChoice prompts the user to select an operating mode.
//
// Basic (non-advanced) prompt shows standard only.
// If the user picks "advanced", all modes are shown.
// The selected mode is persisted via `keylatch config set mode <choice>`.
func setupStepModeChoice(c *cobra.Command, advanced bool) {
	fmt.Fprintln(c.OutOrStdout(), "Operating mode:")
	fmt.Fprintln(c.OutOrStdout(), "  standard   — no canary injection (default)")

	if advanced {
		fmt.Fprintln(c.OutOrStdout(), "  canary     — inject canary tokens for leak detection")
		fmt.Fprintln(c.OutOrStdout(), "  custom     — configure individual flags (edit config.json)")
	} else {
		fmt.Fprintln(c.OutOrStdout(), "  (type 'advanced' to see all modes)")
	}
	fmt.Fprintln(c.OutOrStdout())
	fmt.Fprintf(c.OutOrStdout(), "  Choose mode [standard]: ")

	answer := strings.ToLower(strings.TrimSpace(readLine()))
	if answer == "" || answer == "standard" {
		// Standard is default; no need to write it explicitly.
		fmt.Fprintln(c.OutOrStdout(), "  Operating mode: standard")
		fmt.Fprintln(c.OutOrStdout())
		return
	}

	// If the user typed "advanced" in basic mode, re-prompt with all modes.
	if answer == "advanced" && !advanced {
		fmt.Fprintln(c.OutOrStdout(), "  All modes:")
		fmt.Fprintln(c.OutOrStdout(), "    standard   — no canary injection")
		fmt.Fprintln(c.OutOrStdout(), "    canary    — inject canary tokens for leak detection")
		fmt.Fprintln(c.OutOrStdout(), "    custom     — configure individual flags (edit config.json)")
		fmt.Fprintln(c.OutOrStdout())
		fmt.Fprintf(c.OutOrStdout(), "  Choose mode [standard]: ")
		answer = strings.ToLower(strings.TrimSpace(readLine()))
		if answer == "" {
			answer = "standard"
		}
	}

	if _, err := klruntime.ParseMode(answer); err != nil {
		fmt.Fprintf(c.ErrOrStderr(), "  Unknown mode %q — using standard.\n", answer)
		fmt.Fprintln(c.OutOrStdout())
		return
	}

	// Persist the mode via config.
	cfgPath := paths.Config(llmcontext.DefaultLookup)
	cfg, loadErr := loadConfigOrWarn(c, cfgPath)
	if loadErr != nil {
		fmt.Fprintf(c.ErrOrStderr(), "  Error: %v\n", loadErr)
		fmt.Fprintln(c.OutOrStdout())
		return
	}
	cfg.Mode = answer
	if saveErr := config.Save(cfgPath, cfg); saveErr != nil {
		fmt.Fprintf(c.ErrOrStderr(), "  Warning: could not persist operating mode: %v\n", saveErr)
	} else {
		fmt.Fprintf(c.OutOrStdout(), "  Operating mode: %s\n", answer)
	}
	fmt.Fprintln(c.OutOrStdout())
}

// setupGatewayPSRunner and setupGatewayPSBin back setupStep3SpawnDaemon's
// process-identity verification. Declared as vars
// so tests can inject a mock without touching the real ps binary — same
// injectable-var pattern as stdinScannerFn/storeNewResolver above.
var (
	setupGatewayPSRunner kexec.CommandRunner = kexec.DefaultRunner
	setupGatewayPSBin                        = kexec.Resolve("ps")
)

// setupStep3SpawnDaemon handles [3/5] — initialise and start the gateway.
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
func setupStep3SpawnDaemon(c *cobra.Command) {
	fmt.Fprintln(c.OutOrStdout(), "[3/5] Gateway setup...")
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
		return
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
		return
	}
	fmt.Fprintln(c.OutOrStdout(), "  Gateway ready.")

	fmt.Fprintln(c.OutOrStdout())
}

// setupStep4ConnectProvider handles [4/5] — interactive provider picker.
// Shows a numbered list from the registry; user picks by number or name.
func setupStep4ConnectProvider(c *cobra.Command) {
	fmt.Fprintln(c.OutOrStdout(), "[4/5] Connect your first provider...")
	fmt.Fprintln(c.OutOrStdout())

	// Verify backend was initialized before attempting to connect.
	cfgPath := paths.Config(llmcontext.DefaultLookup)
	if _, err := config.Load(cfgPath); err != nil {
		fmt.Fprintln(c.ErrOrStderr(), "  Warning: backend config not found — skipping provider connection.")
		fmt.Fprintln(c.ErrOrStderr(), "  Run `keylatch setup` to initialise the backend first.")
		fmt.Fprintln(c.OutOrStdout())
		return
	}

	templates := registry.List()

	// Fall back to a minimal default list when the registry is empty.
	type providerEntry struct{ slug, display, category string }
	var entries []providerEntry
	if len(templates) > 0 {
		for _, t := range templates {
			entries = append(entries, providerEntry{t.Provider, t.DisplayName, t.Category})
		}
	} else {
		entries = []providerEntry{
			{"anthropic", "Anthropic", "ai"},
			{"openai", "OpenAI", "ai"},
			{"openrouter", "OpenRouter", "ai"},
			{"sentry", "Sentry", "observability"},
		}
	}

	// Print numbered list.
	for i, e := range entries {
		fmt.Fprintf(c.OutOrStdout(), "  %3d)  %-22s  %s\n", i+1, e.display, e.category)
	}
	fmt.Fprintln(c.OutOrStdout())
	fmt.Fprintf(c.OutOrStdout(), "  Choose [1-%d, name, or Enter to skip]: ", len(entries))

	ans := strings.TrimSpace(readLine())
	if ans == "" || strings.ToLower(ans) == "n" || strings.ToLower(ans) == "no" {
		fmt.Fprintln(c.OutOrStdout(), "  Skipping — run `keylatch connection add <provider>` when ready.")
		fmt.Fprintln(c.OutOrStdout())
		return
	}

	provider := ans
	if n, err := strconv.Atoi(ans); err == nil && n >= 1 && n <= len(entries) {
		provider = entries[n-1].slug
	}

	fmt.Fprintf(c.OutOrStdout(), "  Running: keylatch connection add %s\n\n", provider)
	self, err := os.Executable()
	if err != nil {
		self = "keylatch"
	}
	connectCmd := exec.Command(self, "connection", "add", provider) //nolint:gosec // provider is user-supplied input, not a shell command
	connectCmd.Stdin = os.Stdin
	connectCmd.Stdout = c.OutOrStdout()
	connectCmd.Stderr = c.ErrOrStderr()
	if err := connectCmd.Run(); err != nil {
		fmt.Fprintf(c.ErrOrStderr(), "  keylatch connection add: %v\n", err)
	}

	fmt.Fprintln(c.OutOrStdout())
}

// setupStep5OpenApp handles [5/5] — offer to open the browser UI (optional, default N).
func setupStep5OpenApp(c *cobra.Command) {
	fmt.Fprintln(c.OutOrStdout(), "[5/5] Open Keylatch UI (optional)...")
	fmt.Fprintln(c.OutOrStdout())
	fmt.Fprintf(c.OutOrStdout(), "  Open browser UI now? (y/N): ")

	ans := readLine()
	ans = strings.ToLower(strings.TrimSpace(ans))
	if ans != "y" && ans != "yes" {
		fmt.Fprintln(c.OutOrStdout(), "  Skipping.")
		fmt.Fprintln(c.OutOrStdout())
		printSetupSuccess(c)
		return
	}

	self, err := os.Executable()
	if err != nil {
		self = "keylatch"
	}
	cmd := exec.Command(self, "ui")
	cmd.Stdout = c.OutOrStdout()
	cmd.Stderr = c.ErrOrStderr()
	if err := cmd.Start(); err != nil {
		fmt.Fprintf(c.ErrOrStderr(), "  Could not start browser UI: %v\n", err)
		fmt.Fprintln(c.OutOrStdout(), "  Start it manually with: keylatch ui --no-open")
	} else {
		fmt.Fprintln(c.OutOrStdout(), "  Browser UI starting.")
	}

	fmt.Fprintln(c.OutOrStdout())
	printSetupSuccess(c)
}

// docsURL is the one domain setup points people to.
const docsURL = "https://keylatch.dev"

// printSetupSuccess finishes setup: it makes sure a default-deny policy
// exists, offers the agent guard, shows what `keylatch doctor` reports, and
// prints the next steps.
func printSetupSuccess(c *cobra.Command) {
	setupSafeDefaults(c)
	fmt.Fprintln(c.OutOrStdout(), "You're set up!")
	fmt.Fprintln(c.OutOrStdout())
	fmt.Fprintln(c.OutOrStdout(), "Next steps:")
	fmt.Fprintln(c.OutOrStdout(), "  keylatch connection add <provider>                  connect a provider")
	fmt.Fprintln(c.OutOrStdout(), "  keylatch run <provider> -- <command>         run a command with credentials injected")
	fmt.Fprintln(c.OutOrStdout(), "  keylatch doctor                              health check anytime")
	fmt.Fprintln(c.OutOrStdout())
	fmt.Fprintf(c.OutOrStdout(), "Docs: %s\n", docsURL)
}

// ensureDefaultPolicy creates the default-deny policy when none exists and
// reports whether it did. An existing policy is never replaced.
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

// setupSafeDefaults applies the defaults every set-up machine should have and
// ends with the doctor report.
func setupSafeDefaults(c *cobra.Command) {
	out := c.OutOrStdout()
	fmt.Fprintln(out, "Safe defaults")
	fmt.Fprintln(out)

	switch created, err := ensureDefaultPolicy(); {
	case err != nil:
		fmt.Fprintf(c.ErrOrStderr(), "  Could not write the default policy: %v\n", err)
	case created:
		fmt.Fprintln(out, "  Policy: created a default-deny policy; no caller may use a connection until you allow it.")
	default:
		fmt.Fprintln(out, "  Policy: kept your existing policy.")
	}

	fmt.Fprintf(out, "  Install the Claude Code guard now? (y/N): ")
	if ans := strings.ToLower(strings.TrimSpace(readLine())); ans == "y" || ans == "yes" {
		if _, err := guard.Install(guard.AgentClaudeCode, guard.InstallOpts{}); err != nil {
			fmt.Fprintf(c.ErrOrStderr(), "  Could not install the guard: %v\n  Install it later with: keylatch setup agent claude-code\n", err)
		} else {
			fmt.Fprintln(out, "  Guard: installed for Claude Code.")
		}
	} else {
		fmt.Fprintln(out, "  Guard: skipped. Install it later with: keylatch setup agent claude-code")
	}
	fmt.Fprintln(out)

	fmt.Fprintln(out, "Running keylatch doctor...")
	report, err := doctor.Run(c.Context(), doctor.Options{Env: llmcontext.DefaultLookup})
	if err != nil {
		fmt.Fprintf(c.ErrOrStderr(), "  doctor: %v\n", err)
		return
	}
	printDoctorReport(c, report)
	fmt.Fprintln(out)
}

// setupPromptStorageBranch asks whether the user wants local AEAD storage or an
// external provider-reference URI. Returns "local", "reference", or an error if
// the user chose to quit.
//
// The storage branch lets users choose local encrypted storage or an external reference.
func setupPromptStorageBranch(c *cobra.Command) (string, error) {
	fmt.Fprintln(c.OutOrStdout(), "How would you like to connect credentials?")
	fmt.Fprintln(c.OutOrStdout(), "  local     — connect a password manager (op, bw) and let Keylatch broker it")
	fmt.Fprintln(c.OutOrStdout(), "  reference — reference a secret from a password manager (op://, aws-sm://, hashivault://, bw://)")
	fmt.Fprintln(c.OutOrStdout())
	fmt.Fprintf(c.OutOrStdout(), "  Connect a password manager or reference a secret from one? [local/reference/q]: ")

	for {
		answer := strings.ToLower(strings.TrimSpace(readLine()))
		switch answer {
		case "", "local", "l":
			fmt.Fprintln(c.OutOrStdout())
			return "local", nil
		case "reference", "ref", "r":
			fmt.Fprintln(c.OutOrStdout())
			return "reference", nil
		case "q", "quit", "exit":
			fmt.Fprintln(c.OutOrStdout(), "Setup cancelled.")
			os.Exit(exitcode.OK)
			return "", nil
		default:
			fmt.Fprintf(c.OutOrStdout(), "  Please enter 'local', 'reference', or 'q' to quit: ")
		}
	}
}

// setupRunReferenceBranch handles the "reference" branch of the setup wizard.
//
// Steps:
//  1. Prompt for the provider-ref URI (e.g. op://vault/item/field).
//  2. Validate the URI format via store.ValidateProviderRefURI.
//  3. Attempt a dry-run resolution to verify the external CLI is reachable.
//  4. On success: print a confirmation message and next-step hint.
//
// Reference branch: store a provider URI and resolve it at runtime.
func setupRunReferenceBranch(c *cobra.Command, ctx context.Context) error {
	fmt.Fprintln(c.OutOrStdout(), "Reference mode: Keylatch will store a URI and resolve it at runtime.")
	fmt.Fprintln(c.OutOrStdout(), "Supported URI schemes: op://, aws-sm://, hashivault://, bw://")
	fmt.Fprintln(c.OutOrStdout())
	fmt.Fprintln(c.OutOrStdout(), "Example URIs:")
	fmt.Fprintln(c.OutOrStdout(), "  op://Private/Anthropic/api_key")
	fmt.Fprintln(c.OutOrStdout(), "  aws-sm://us-east-1/my-secret")
	fmt.Fprintln(c.OutOrStdout(), "  hashivault://secret/myapp/config#api_key")
	fmt.Fprintln(c.OutOrStdout())
	fmt.Fprintf(c.OutOrStdout(), "  Provider reference URI: ")

	uri := strings.TrimSpace(readLine())
	if uri == "" {
		fmt.Fprintln(c.ErrOrStderr(), "Error: URI is required for reference mode.")
		os.Exit(exitcode.UserError)
		return nil
	}

	// Step 2: validate URI format.
	if err := store.ValidateProviderRefURI(uri); err != nil {
		fmt.Fprintf(c.ErrOrStderr(), "Error: invalid provider-ref URI: %v\n", err)
		fmt.Fprintln(c.ErrOrStderr(), "  Run 'keylatch setup' again with a valid URI.")
		os.Exit(exitcode.UserError)
		return nil
	}

	// Validate each path segment of the URI to prevent injection via shell exec.
	// Strip the scheme prefix (e.g. "op://") and split the remainder on "/".
	// Fragments (#) are treated as a separate segment.
	if segErr := validateURISegments(uri); segErr != nil {
		cliErr := NewUsageError("provider-ref URI contains an invalid segment: %v", segErr)
		fmt.Fprint(c.ErrOrStderr(), cliErr.Stderr())
		os.Exit(exitcode.UserError)
		return nil
	}

	fmt.Fprintf(c.OutOrStdout(), "  URI format: valid\n")

	// Step 3: dry-run resolution — verify the external CLI is reachable.
	fmt.Fprintf(c.OutOrStdout(), "  Verifying external store is reachable (dry-run)...")
	r := storeNewResolver()
	resolveCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	resolveWarning := false
	if _, resolveErr := r.Resolve(resolveCtx, uri); resolveErr != nil {
		// Resolution failed — warn but do not block setup. The URI may be valid
		// but the external CLI might not be authenticated yet.
		fmt.Fprintln(c.OutOrStdout(), " warning")
		fmt.Fprintf(c.ErrOrStderr(), "  Warning: dry-run resolution failed: %v\n", resolveErr)
		resolveWarning = true
	} else {
		fmt.Fprintln(c.OutOrStdout(), " ok")
	}

	// Step 4: persist the URI to config so it can be referenced later.
	cfgPath := paths.Config(llmcontext.DefaultLookup)
	cfg, loadErr := loadConfigOrWarn(c, cfgPath)
	if loadErr != nil {
		fmt.Fprintf(c.ErrOrStderr(), "  Error: %v\n", loadErr)
		os.Exit(exitcode.OperationFailed)
		return nil
	}
	cfg.DefaultProviderRef = uri
	if saveErr := config.Save(cfgPath, cfg); saveErr != nil {
		fmt.Fprintf(c.ErrOrStderr(), "  Error: could not persist provider-ref URI: %v\n", saveErr)
		os.Exit(exitcode.OperationFailed)
		return nil
	}

	if resolveWarning {
		fmt.Fprintln(c.ErrOrStderr(), "  Ensure the external CLI is authenticated before using 'keylatch run'.")
	}

	// Step 5: report what was stored and print next-step hint.
	fmt.Fprintln(c.OutOrStdout())
	fmt.Fprintln(c.OutOrStdout(), "URI saved.")
	fmt.Fprintln(c.OutOrStdout())
	fmt.Fprintln(c.OutOrStdout(), "What was stored:")
	fmt.Fprintf(c.OutOrStdout(), "  provider-ref URI: %s\n", uri)
	fmt.Fprintln(c.OutOrStdout())
	fmt.Fprintln(c.OutOrStdout(), "Next: run `keylatch connection add <provider> --provider-ref api_key=<uri>` to finish enrollment.")
	fmt.Fprintf(c.OutOrStdout(), "  Example: keylatch connection add <provider> --provider-ref api_key=%s\n", uri)

	return nil
}

// validateURISegments checks that every path segment in a provider-ref URI
// matches validURISegment. This prevents injection when the URI is later used
// in a shell exec (e.g. `op read op://vault/item/field`).
//
// It is called by setupRunReferenceBranch before persistence or exec.
func validateURISegments(uri string) error {
	// Strip scheme (everything up to and including "://").
	idx := strings.Index(uri, "://")
	if idx < 0 {
		return fmt.Errorf("no scheme separator in URI")
	}
	rest := uri[idx+3:]
	if uri[:idx] == "bw" {
		return nil
	}

	// Separate fragment (#field) if present.
	fragment := ""
	if fi := strings.LastIndex(rest, "#"); fi >= 0 {
		fragment = rest[fi+1:]
		rest = rest[:fi]
	}

	segments := strings.Split(rest, "/")
	for _, seg := range segments {
		if seg == "" {
			continue
		}
		if !validURISegment.MatchString(seg) {
			return fmt.Errorf("segment %q contains characters outside [A-Za-z0-9_\\-.]", seg)
		}
		if seg == ".." || seg == "." {
			return fmt.Errorf("segment %q: dot-segments not permitted in provider reference URI", seg)
		}
	}
	if fragment != "" && !validURISegment.MatchString(fragment) {
		return fmt.Errorf("fragment %q contains characters outside [A-Za-z0-9_\\-.]", fragment)
	}
	return nil
}

// detectCLI returns "detected" or "not detected" for a CLI binary.
func detectCLI(name string) string {
	_, err := findExecutable(name)
	if err != nil {
		return "not detected"
	}
	return "detected"
}

// findExecutable looks up a binary in PATH, correctly checking executable permission bits.
func findExecutable(name string) (string, error) {
	return exec.LookPath(name)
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
