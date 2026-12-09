// Package cli contains gateway subcommands.
package cli

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/keylatch/keylatch/internal/audit"
	kexec "github.com/keylatch/keylatch/internal/exec"
	"github.com/keylatch/keylatch/internal/exitcode"
	"github.com/keylatch/keylatch/internal/gateway"
	"github.com/keylatch/keylatch/internal/gateway/docker"
	"github.com/keylatch/keylatch/internal/gateway/token"
	"github.com/keylatch/keylatch/internal/llmcontext"
	"github.com/keylatch/keylatch/internal/paths"
	"github.com/keylatch/keylatch/internal/policy"
	"github.com/keylatch/keylatch/internal/presence"
	"github.com/keylatch/keylatch/internal/proc"
	"github.com/keylatch/keylatch/internal/proxy"
	"github.com/keylatch/keylatch/internal/version"
	"github.com/spf13/cobra"
)

// desktopAppRunningFunc and launchctlRunFunc are declared as vars (mirroring
// stdinScannerFn in setup_cmd.go) so tests can substitute fakes without ever
// touching the real process table or invoking the real launchctl binary.
var (
	desktopAppRunningFunc = desktopAppRunning
	launchctlRunFunc      = func(args ...string) ([]byte, error) {
		return exec.Command("launchctl", args...).CombinedOutput() //nolint:gosec // args are fixed, non-user-controlled
	}
)

// newGatewayInstallCmd returns the `keylatch gateway up --service` command.
// On macOS it writes the keylatchd launchd plist and loads it via launchctl.
// On other platforms it prints an unsupported message.
func newGatewayInstallCmd() *cobra.Command {
	var f gatewayServiceFlags
	cmd := &cobra.Command{
		Use:   "install",
		Short: "Install keylatchd, or with --backend-credential or --binary the gateway itself, as a launchd service (macOS only)",
		Long: `Without flags, installs keylatchd as a launchd service. With --backend-credential or
--binary installs a LaunchAgent that runs 'keylatch gateway up'. The gateway reads its
settings (listen address, allowed sources, GitHub mint, proxy listeners) from the operator
config that 'keylatch gateway apply -f FILE' writes. It starts at login, not at boot.

macOS has no systemd-creds. A --backend-credential <cred-name>=<ENV_VAR> secret is read at start
from the login Keychain. How to store it: docs/gateway-service.md#macos-backend-credentials`,
		RunE: func(c *cobra.Command, _ []string) error {
			if f.used(c) {
				return installGatewayLaunchd(c, &f)
			}
			if runtime.GOOS != "darwin" {
				fmt.Fprintln(c.OutOrStdout(), "  gateway install is not supported on this platform")
				return nil
			}

			if desktopAppRunningFunc() {
				fmt.Fprintln(c.OutOrStdout(), "  Keylatch.app is already managing keylatchd — skipping launchd install to avoid a port 7890 conflict.")
				return nil
			}

			plistPath := launchdPlistPath()
			if err := installLaunchdPlist(plistPath); err != nil {
				fmt.Fprintf(c.ErrOrStderr(), "  gateway install: %v\n", err)
				return reported(exitcode.OperationFailed, err)
			}

			// Idempotency check: `launchctl load -w` on an already-loaded
			// label can hard-error on some macOS versions ("service already
			// loaded") even though nothing is actually wrong. `launchctl
			// list <label>` exits 0 iff the label is currently loaded — skip
			// the load call entirely in that case rather than risking a
			// spurious failure on a harmless re-run.
			if _, err := launchctlRunFunc("list", launchdServiceLabel()); err == nil {
				fmt.Fprintf(c.OutOrStdout(), "  keylatchd already installed and loaded (label: %s) — skipping\n", launchdServiceLabel())
				return nil
			}

			if out, err := launchctlRunFunc("load", "-w", plistPath); err != nil {
				fmt.Fprintf(c.ErrOrStderr(), "  gateway install: launchctl load: %v\n", err)
				if len(out) > 0 {
					fmt.Fprintf(c.ErrOrStderr(), "  %s\n", strings.TrimSpace(string(out)))
				}
				return reported(exitcode.OperationFailed, err)
			}

			fmt.Fprintf(c.OutOrStdout(), "  keylatchd installed and loaded from %s\n", filepath.Base(plistPath))
			return nil
		},
	}
	f.bind(cmd)
	return cmd
}

// --- gateway init ---

func newGatewayInitCmd() *cobra.Command {
	var useDocker bool
	cmd := &cobra.Command{
		Use:   "init",
		Short: "Initialise the gateway (generate signing key, config)",
		RunE: func(c *cobra.Command, _ []string) error {
			env := llmcontext.DefaultLookup

			// Create gateway directory.
			gatewayDir := paths.GatewayDir(env)
			if err := os.MkdirAll(gatewayDir, 0o700); err != nil {
				return fmt.Errorf("gateway init: mkdir %q: %w", gatewayDir, err)
			}

			// The signing key lives wrapped by the KEK; a raw key file from
			// an older install is migrated here.
			_, wrappedErr := os.Stat(paths.GatewaySigningKeyWrapped(env))
			_, legacyErr := os.Stat(paths.GatewaySigningKey(env))
			keyExisted := wrappedErr == nil || legacyErr == nil
			key, err := LoadGatewaySigningKey(env, true)
			if err != nil {
				return fmt.Errorf("gateway init: signing key: %w", err)
			}
			clear(key)
			switch {
			case legacyErr == nil:
				fmt.Fprintln(c.OutOrStdout(), "gateway: signing key migrated under the KEK")
			case keyExisted:
				fmt.Fprintln(c.OutOrStdout(), "gateway: signing key already exists")
			default:
				fmt.Fprintln(c.OutOrStdout(), "gateway: signing key generated")
			}

			// Write gateway config. A re-run must not clobber a
			// previously customised bind/mode — only missing fields are
			// filled with defaults, existing values are kept as-is.
			cfgPath := paths.GatewayConfig(env)
			defaults := map[string]interface{}{
				"version": version.Version,
				"bind":    "127.0.0.1:7878",
				"mode":    "local_process",
			}

			cfg := map[string]interface{}{}
			existed := false
			if data, readErr := os.ReadFile(cfgPath); readErr == nil {
				existed = true
				if jsonErr := json.Unmarshal(data, &cfg); jsonErr != nil {
					fmt.Fprintf(c.ErrOrStderr(), "gateway: warning: existing config at %s is not valid JSON (%v) — rewriting with defaults\n", cfgPath, jsonErr)
					cfg = map[string]interface{}{}
					existed = false
				}
			}

			var kept, filled []string
			for k, v := range defaults {
				if k == "version" {
					// version always tracks the current build; it is not a
					// user-customisable field.
					cfg[k] = v
					continue
				}
				if _, ok := cfg[k]; ok {
					kept = append(kept, k)
					continue
				}
				cfg[k] = v
				filled = append(filled, k)
			}

			cfgData, _ := json.MarshalIndent(cfg, "", "  ")
			if err := os.WriteFile(cfgPath, cfgData, 0o600); err != nil {
				return fmt.Errorf("gateway init: write config: %w", err)
			}
			_ = os.Chmod(cfgPath, 0o600)

			if existed && len(kept) > 0 {
				sort.Strings(kept)
				fmt.Fprintf(c.OutOrStdout(), "gateway: kept existing values: %s\n", strings.Join(kept, ", "))
			}
			if len(filled) > 0 {
				sort.Strings(filled)
				fmt.Fprintf(c.OutOrStdout(), "gateway: filled missing fields with defaults: %s\n", strings.Join(filled, ", "))
			}
			fmt.Fprintf(c.OutOrStdout(), "gateway: config written to %s\n", cfgPath)

			// Optionally write Docker Compose.
			if useDocker {
				composePath := filepath.Join(paths.GatewayDir(env), "docker-compose.yml")
				if err := docker.WriteAt(composePath, docker.ComposeOptions{
					Port:    7878,
					Version: version.Version,
				}); err != nil {
					return fmt.Errorf("gateway init: write compose: %w", err)
				}
				fmt.Fprintf(c.OutOrStdout(), "gateway: docker-compose.yml written to %s\n", composePath)
			}

			return nil
		},
	}
	cmd.Flags().BoolVar(&useDocker, "docker", false, "also generate Docker Compose file")
	return cmd
}

// --- gateway up ---

func newGatewayUpCmd() *cobra.Command {
	var (
		port          int
		detach        bool
		unsafeBindAll bool
		budgetPerHour float64
		budgetPerDay  float64
		force         bool
		noAudit       bool
		backendCreds  []string
		proxyListens  []string
	)
	cmd := &cobra.Command{
		Use:   "up",
		Short: "Start the local process gateway",
		RunE: func(c *cobra.Command, _ []string) error {
			env := llmcontext.DefaultLookup

			// The operator config (written by `gateway apply`) is the source of
			// truth. A missing file leaves the defaults; one that exists but
			// cannot be read or decoded stops the gateway, which would
			// otherwise run on a loopback listener and no backend.
			opCfg, cfgErr := mintPolicyConfig()
			if cfgErr != nil {
				opPath := "the operator config"
				if home, herr := operatorHome(); herr == nil {
					opPath = paths.DefaultConfig(home)
					cfgErr = describeConfigError(opPath, cfgErr)
				}
				return NewUsageError("gateway up: %s cannot be used: %v", opPath, cfgErr)
			}
			cfgSettings := settingsFromConfig(opCfg)
			var listenAddr string
			if cfgSettings.Listen != "" {
				if err := cfgSettings.validate(); err != nil {
					fmt.Fprintf(c.ErrOrStderr(), "gateway: config gateway.service: %v\n", err)
					return reported(exitcode.UserError, err)
				}
				listenAddr = cfgSettings.Listen
			}
			allowSources := cfgSettings.AllowSource
			if len(allowSources) == 0 {
				allowSources = gateway.AllowSourcesFromEnv(env)
			}
			githubMint := cfgSettings.GitHubMint

			// Validate before any detach so a typo fails in the foreground.
			sourcePrefixes, srcErr := gateway.ParseAllowSources(allowSources)
			if srcErr != nil {
				fmt.Fprintf(c.ErrOrStderr(), "gateway: %v\n", srcErr)
				return reported(exitcode.UserError, srcErr)
			}

			proxyLs, plErr := parseProxyListeners(proxyListens)
			if plErr != nil {
				fmt.Fprintf(c.ErrOrStderr(), "gateway: %v\n", plErr)
				return reported(exitcode.UserError, plErr)
			}
			if len(proxyLs) == 0 {
				proxyLs = proxyListenersFromConfig(opCfg)
			}

			// Check if gateway is already running. With --force, a
			// "running" pid is not taken at face value — it may be a stale
			// pid file pointing at a recycled, unrelated process.
			pidPath := paths.GatewayPID(env)
			action, runningPID, note := resolveGatewayUpRunning(c.Context(), pidPath, force, kexec.DefaultRunner, kexec.Resolve("ps"))
			switch action {
			case gatewayUpRefuse:
				fmt.Fprintf(c.ErrOrStderr(), "Error: Gateway is already running (pid: %d).\n", runningPID)
				if note != "" {
					fmt.Fprintf(c.ErrOrStderr(), "  %s\n", note)
				}
				fmt.Fprintln(c.ErrOrStderr())
				fmt.Fprintln(c.ErrOrStderr(), "  Use `keylatch gateway down` to stop it.")
				return reported(exitcode.UserError, nil)
			case gatewayUpProceed:
				if note != "" {
					fmt.Fprintf(c.OutOrStdout(), "gateway: %s\n", note)
				}
			}

			if noAudit {
				if detach {
					return withExitCode(exitcode.UserError, fmt.Errorf("gateway up: --no-audit needs a human at the terminal and cannot be combined with --detach"))
				}
				if _, err := requirePresence(c.Context(), presence.ActionGatewayNoAudit,
					"Start the gateway without an audit log: credential reads will not be recorded"); err != nil {
					return err
				}
			}

			if detach {
				// Refuse --detach when running via `go run`.
				// `go run` compiles to a temp binary; re-exec'ing it would
				// either fail (binary deleted) or start a dangling process
				// tied to the go run session. Detect this condition early.
				if isGoRunArtifact() {
					fmt.Fprintln(c.ErrOrStderr(), "Error: --detach is not supported when running via `go run`.")
					fmt.Fprintln(c.ErrOrStderr(), "  Build first: go build -o keylatch ./cmd/keylatch && ./keylatch gateway up --detach")
					return reported(exitcode.UserError, nil)
				}

				// Detach: relaunch this binary without --detach so the child
				// runs as an independent background process; it reads the same
				// operator config and environment. Platform-specific
				// isolation (new session / new process group) is handled by
				// startDetached, defined in gateway_cmd_unix.go / gateway_cmd_windows.go.
				childArgs := []string{"gateway", "up", fmt.Sprintf("--port=%d", port)}
				if unsafeBindAll {
					childArgs = append(childArgs, "--unsafe-bind-all")
				}
				if budgetPerHour > 0 {
					childArgs = append(childArgs, fmt.Sprintf("--budget-per-hour=%g", budgetPerHour))
				}
				if budgetPerDay > 0 {
					childArgs = append(childArgs, fmt.Sprintf("--budget-per-day=%g", budgetPerDay))
				}
				for _, bc := range backendCreds {
					childArgs = append(childArgs, "--backend-credential="+bc)
				}
				for _, v := range proxyListens {
					childArgs = append(childArgs, "--proxy-listen="+v)
				}
				if err := startDetached(childArgs, pidPath); err != nil {
					return err
				}
				// Poll for PID file written by child (up to 3 s).
				deadline := time.Now().Add(3 * time.Second)
				for time.Now().Before(deadline) {
					if data, err := os.ReadFile(pidPath); err == nil {
						fmt.Fprintf(c.OutOrStdout(), "gateway: started in background (pid: %s)\n", strings.TrimSpace(string(data)))
						return nil
					}
					time.Sleep(50 * time.Millisecond)
				}
				fmt.Fprintln(c.OutOrStdout(), "gateway: started in background")
				return nil
			}

			// The gateway holds the unwrapped signing key and credentials in
			// memory: keep other processes of this user from reading them.
			if err := proc.Harden(); err != nil {
				fmt.Fprintf(c.ErrOrStderr(), "gateway: process hardening incomplete: %v\n", err)
			}

			// Load signing key (migrating a raw key file on first start).
			signingKey, err := LoadGatewaySigningKey(env, false)
			if err != nil {
				return fmt.Errorf("gateway up: read signing key: %w", err)
			}

			// LLM sessions never get a non-loopback bind, regardless of flags/env
			// (fail closed). gateway.New() enforces this independently; suppressing
			// the inputs here keeps the CLI's own messaging/printed address accurate.
			isLLM := llmcontext.IsLLMSession(env)
			effectiveListenAddr := listenAddr
			bindEnv := env
			if isLLM {
				if unsafeBindAll {
					fmt.Fprintln(c.ErrOrStderr(), "gateway: LLM session detected — --unsafe-bind-all ignored")
					unsafeBindAll = false
				}
				if effectiveListenAddr != "" || env(gateway.EnvListenKey) != "" {
					fmt.Fprintln(c.ErrOrStderr(), "gateway: LLM session detected — the listen address (operator config or KEYLATCH_GATEWAY_LISTEN) ignored")
					effectiveListenAddr = ""
					bindEnv = func(string) string { return "" }
				}
			}
			bind, allowExternalBind, bindErr := resolveAndValidateGatewayBindAddr(port, effectiveListenAddr, unsafeBindAll, bindEnv)
			if bindErr != nil {
				fmt.Fprintf(c.ErrOrStderr(), "gateway: %v\n", bindErr)
				return reported(exitcode.UserError, bindErr)
			}
			unsafeBindAll = unsafeBindAll || allowExternalBind

			ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
			defer cancel()

			// Operator-wide request budgets, per actor, kept with the gateway's
			// state so a restart does not reset them (0 = disabled). Budgets a
			// policy rule carries are read from the policy by the gateway.
			defaultBudgets, budgetErr := defaultRequestBudgets(budgetPerHour, budgetPerDay)
			if budgetErr != nil {
				return NewUsageError("gateway up: %v", budgetErr)
			}

			// Unattended backend access: export sealed credentials before the
			// backend is selected. A failed check does not stop the gateway, so a
			// boot before the network is up recovers on its own.
			if len(backendCreds) > 0 {
				parsed, perr := parseBackendCredentials(backendCreds)
				if perr != nil {
					return NewUsageError("gateway up: %v", perr)
				}
				if err := exportBackendCredentials(parsed); err != nil {
					return NewBackendUnavailable("gateway up: %v", err)
				}
				for _, bc := range parsed {
					fmt.Fprintf(c.ErrOrStderr(), "gateway: backend credential %s: %s\n", bc.Name, backendVerdict(ctx, bc.Env, nil))
				}
			}

			// The gateway's job is to inject the provider credential into the
			// upstream request; without a vault it would forward requests
			// unauthenticated, so an unusable backend is fatal here.
			cliCfg, cliCfgErr := loadGatewayConfig()
			if cliCfgErr != nil {
				return NewUsageError("gateway up: %v", cliCfgErr)
			}
			var maxBody int64
			if cliCfg.Gateway != nil {
				maxBody = cliCfg.Gateway.MaxBody
			}
			vaultReader, err := newGatewayVaultReader(ctx, cliCfg, env)
			if err != nil {
				return NewBackendUnavailable("gateway up: %v", err)
			}

			// Every credential read is audited; without a log the gateway
			// would hand credentials upstream with no trail.
			var auditLogger *audit.Logger
			if noAudit {
				fmt.Fprintln(c.ErrOrStderr(), "gateway: audit log disabled for this run; credential reads are not recorded")
			} else {
				l, auditCleanup, err := requireAuditLogger("gateway up")
				if err != nil {
					return err
				}
				defer auditCleanup()
				auditLogger = l
				// The head hash goes to the OS log at start so a log truncated
				// while the gateway was down can be caught later.
				if err := auditLogger.Anchor(); err != nil {
					fmt.Fprintf(c.ErrOrStderr(), "gateway: audit anchor not written to the OS log: %v\n", err)
				}
			}

			var mintOpts *gateway.GitHubMintOptions
			if githubMint != "" && noAudit {
				return fmt.Errorf("gateway up: github_mint needs the audit log; drop --no-audit")
			}
			if githubMint != "" {
				mintOpts, err = gatewayGitHubMintOptions(githubMint)
				if err != nil {
					return err
				}
			}

			// One listener per configured proxy address; each serves the
			// installations configured for it behind the same source
			// allowlist and caller token.
			servers := make([]*proxy.Server, 0, len(proxyLs))
			for _, pl := range proxyLs {
				psrv, perr := newGitHubProxy(gitHubProxyParams{
					Connection: pl.Connection, Listen: pl.Addr, AllowSources: sourcePrefixes, Lookup: env,
					Config: opCfg, Vault: vaultReader, Audit: audit.AsEmitter(auditLogger),
					SigningKey: signingKey, TokenStorePath: paths.GatewayTokens(env),
				})
				if perr != nil {
					return perr
				}
				servers = append(servers, psrv)
				fmt.Fprintf(c.OutOrStdout(), "gateway: GitHub proxy for %s listening on %s\n", pl.Connection, pl.Addr)
			}
			if len(proxyLs) > 0 {
				switch static, auto := proxyStaticTokenEnabled(cfgSettings, env); {
				case static && auto:
					fmt.Fprintln(c.ErrOrStderr(), "gateway: the GitHub proxy accepts the static proxy-token file because it exists (deprecated); give guests a gateway token with --allow github.proxy, then set proxy_static_token false (docs/gateway-service.md)")
				case static:
					fmt.Fprintln(c.ErrOrStderr(), "gateway: the GitHub proxy accepts gateway tokens with github.proxy and the static proxy-token file")
				default:
					fmt.Fprintln(c.ErrOrStderr(), "gateway: the GitHub proxy accepts gateway tokens with github.proxy only")
				}
			}
			effective := cfgSettings
			effective.Listen, effective.AllowSource, effective.GitHubMint = listenAddr, allowSources, githubMint
			if listenAddr == "" {
				effective.Listen = bind
			}
			info := buildGatewayInfo(opCfg, effective, env)
			if noAudit {
				info.Audit = "off"
			}

			opts := gateway.ServerOptions{
				Info:              info,
				AllowSources:      sourcePrefixes,
				AllowAnySource:    cfgSettings.AllowAnySource,
				GitHubMint:        mintOpts,
				Bind:              bind,
				SigningKey:        signingKey,
				Mode:              gateway.ModeLocalProcess,
				Env:               env,
				ApprovalsDir:      paths.ApprovalsDir(env),
				TokenStorePath:    paths.GatewayTokens(env),
				AllowExternalBind: unsafeBindAll,
				AuditLogger:       auditLogger,
				NoAudit:           noAudit,
				DefaultBudgets:    defaultBudgets,
				Vault:             vaultReader,
				MaxBody:           maxBody,
				// PolicyPath: default policy location. New() treats a
				// missing file as "not configured" and stays pass-through —
				// this does not change behavior for operators who have
				// never created a policy file.
				PolicyPath: paths.Policy(env),
			}

			srv, err := gateway.New(opts)
			if err != nil {
				return fmt.Errorf("gateway up: %w", err)
			}
			// Every way out from here releases the budget counters, including
			// those taken before Serve runs.
			defer func() { _ = srv.Stop() }()

			// Write PID file atomically (write-to-tmp then rename) so the
			// parent's poll loop sees a complete file or nothing at all.
			if err := gateway.WritePID(pidPath, os.Getpid()); err != nil {
				return fmt.Errorf("gateway up: write PID: %w", err)
			}
			defer func() { _ = os.Remove(pidPath) }() //nolint:errcheck // PID cleanup on exit; error non-actionable in defer
			if noAudit {
				marker := gatewayNoAuditMarker(env)
				if err := os.WriteFile(marker, []byte("no-audit\n"), 0o600); err != nil {
					return fmt.Errorf("gateway up: record that the audit log is off: %w", err)
				}
				defer func() { _ = os.Remove(marker) }() //nolint:errcheck // marker cleanup on exit
				fmt.Fprintln(c.ErrOrStderr(), "gateway: --no-audit is on: credential reads are not recorded and are not refused when the audit log is unavailable")
			}

			fmt.Fprintf(c.OutOrStdout(), "gateway: listening on %s\n", bind)

			if len(servers) == 0 {
				return srv.Serve(ctx)
			}
			done := make(chan error, len(servers)+1)
			go func() { done <- srv.Serve(ctx) }()
			for _, psrv := range servers {
				go func() { done <- psrv.Serve(ctx) }()
			}
			first := <-done
			cancel()
			for range servers {
				if err := <-done; first == nil {
					first = err
				}
			}
			return first
		},
	}
	cmd.Flags().IntVar(&port, "port", 7878, "port to listen on")
	cmd.Flags().BoolVar(&detach, "detach", false, "run gateway as a background process")
	cmd.Flags().BoolVar(&unsafeBindAll, "unsafe-bind-all", false, "allow non-loopback bind (non-LLM sessions only)")
	cmd.Flags().Float64Var(&budgetPerHour, "budget-per-hour", 0, "default budget: most requests one actor may make through the gateway in any hour, across all connections; kept across restarts; applies only where no policy rule with a budget matches the request, since a rule's budget replaces it (0 = none)")
	cmd.Flags().Float64Var(&budgetPerDay, "budget-per-day", 0, "default budget: most requests one actor may make through the gateway in any 24 hours, across all connections; kept across restarts; applies only where no policy rule with a budget matches the request, since a rule's budget replaces it (0 = none)")
	cmd.Flags().BoolVar(&noAudit, "no-audit", false, "start without an audit log (needs a human at the terminal; foreground only)")
	cmd.Flags().StringArrayVar(&backendCreds, "backend-credential", nil, "<cred-name>=<ENV_VAR>, repeatable: export the systemd credential <cred-name> from $CREDENTIALS_DIRECTORY as ENV_VAR (a variable a backend reads a secret from) before the backend opens")
	cmd.Flags().StringArrayVar(&proxyListens, "proxy-listen", nil, "GitHub-injecting CONNECT proxy as <ip:port>=<github-app connection>, repeatable (one listener per installation); needs a matching proxy.github entry in the operator config")
	cmd.Flags().BoolVar(&force, "force", false, "when the gateway appears to be running, verify process identity and recover from a stale PID file if it doesn't match a keylatch process")
	return cmd
}

// gatewayUpAction is the decision resolveGatewayUpRunning returns to RunE.
type gatewayUpAction int

const (
	// gatewayUpProceed: no gateway is running (or a stale PID was
	// successfully recovered) — safe to continue starting a new one.
	gatewayUpProceed gatewayUpAction = iota
	// gatewayUpRefuse: a gateway is running (and, if --force was used,
	// process identity verification confirmed it, or verification is
	// unsupported/inconclusive without --force) — RunE must exit non-zero.
	gatewayUpRefuse
)

// resolveGatewayUpRunning checks whether the gateway is already running and,
// if force is true, attempts best-effort stale-PID recovery via process
// identity verification: IsRunning only signal-0-probes the pid, so a
// recycled pid can false-positive as "gateway running".
//
// Side effect: when recovery succeeds (pid confirmed stale, or identity is
// inconclusive and force was explicitly requested), the PID file is removed
// so gateway up can proceed to start a fresh instance.
//
// Kept as a standalone, side-effect-isolated function (rather than inlined
// in RunE) so it is unit-testable with a mocked runner and without starting
// a real server.
func resolveGatewayUpRunning(ctx context.Context, pidPath string, force bool, runner kexec.CommandRunner, psBin string) (action gatewayUpAction, pid int, note string) {
	pid, running := gateway.IsRunning(pidPath)
	if !running {
		return gatewayUpProceed, 0, ""
	}
	if !force {
		return gatewayUpRefuse, pid, ""
	}
	if runtime.GOOS == "windows" {
		return gatewayUpRefuse, pid, "--force stale-PID recovery via process-identity verification is not supported on this platform; stop the running gateway with `keylatch gateway down` or `keylatch daemon stop --force` (removes the PID file without signaling)."
	}

	matched, checked := gateway.VerifyProcessIdentity(ctx, runner, psBin, pid)
	switch {
	case checked && matched:
		return gatewayUpRefuse, pid, "process identity verification confirmed pid belongs to a running keylatch gateway — refusing even with --force."
	case checked && !matched:
		_ = gateway.RemovePID(pidPath)
		return gatewayUpProceed, pid, fmt.Sprintf("stale PID file recovered — pid %d does not look like a keylatch process; removed and starting fresh.", pid)
	default:
		// Inconclusive: checked=false covers both
		// "the process legitimately died between IsRunning's probe and this
		// ps call" (safe to proceed) and "ps itself failed for an unrelated
		// reason — missing binary, sandboxed environment, permission issue —
		// while the original process is still alive and healthy" (NOT safe
		// to proceed: removing the PID file here would let a second gateway
		// start alongside a live one, with the PID file only tracking the
		// new instance). VerifyProcessIdentity gives no way to distinguish
		// these, so fail safe: refuse and never touch the PID file on
		// inconclusive evidence — require an explicit human decision instead
		// of guessing.
		return gatewayUpRefuse, pid, fmt.Sprintf("could not verify process identity for pid %d — refusing to remove its PID file on inconclusive evidence. If you have confirmed pid %d is not a keylatch process, stop it or delete %s yourself, then retry.", pid, pid, pidPath)
	}
}

// resolveAndValidateGatewayBindAddr wraps gateway.ResolveBindAddr with the
// same validateHostPort check used for KEYLATCH_GATEWAY_ADDR/
// KEYLATCH_PROXY_ADDR (docker-server-security hardening), so a malformed
// configured listen address or KEYLATCH_GATEWAY_LISTEN value produces a clean exitcode.UserError
// message here instead of a raw net.Listen error surfacing later inside
// gateway.New()/Serve().
//
// Kept as a standalone, side-effect-free function (rather than inlined in
// RunE) so it can be unit tested without starting a real server.
func resolveAndValidateGatewayBindAddr(port int, listenAddr string, unsafeBindAll bool, bindEnv llmcontext.Lookup) (bind string, allowExternal bool, err error) {
	bind, allowExternal = gateway.ResolveBindAddr(port, listenAddr, unsafeBindAll, bindEnv)
	if err := validateHostPort(bind); err != nil {
		return "", false, err
	}
	return bind, allowExternal, nil
}

// --- gateway down ---

// gatewayDownAction is the decision resolveGatewayDownAction returns to RunE.
type gatewayDownAction int

const (
	// gatewayDownProceed: process identity verification confirmed the PID
	// belongs to a keylatch process (or verification is unsupported on this
	// platform, or was overridden with --force) — safe to signal it.
	gatewayDownProceed gatewayDownAction = iota
	// gatewayDownStalePID: verification confirmed the PID does NOT belong to
	// a keylatch process — do not signal an unrelated process; just clean up
	// the stale PID file.
	gatewayDownStalePID
	// gatewayDownRefuse: verification was inconclusive and --force was not
	// given — refuse to signal on unverifiable evidence rather than risk
	// killing an unrelated process that happens to have reused the PID.
	gatewayDownRefuse
)

// resolveGatewayDownAction mirrors resolveGatewayUpRunning's process-identity
// verification for the stop path: IsRunning only signal-0-probes the
// pid, so a recycled pid can belong to a completely unrelated process by the
// time `gateway down` runs — sending SIGTERM there kills someone else's
// process instead of doing nothing. `gateway up --force` already gets this
// protection; `down` previously had none.
//
// Kept as a standalone, side-effect-isolated function (rather than inlined
// in RunE) so it is unit-testable with a mocked runner and without sending a
// real signal.
func resolveGatewayDownAction(ctx context.Context, pid int, pidPath string, force bool, runner kexec.CommandRunner, psBin string) (action gatewayDownAction, note string) {
	if runtime.GOOS == "windows" {
		// ps-based identity verification is unavailable on this platform;
		// behave as before (matches resolveGatewayUpRunning's Windows note,
		// which tells users `gateway down` still works unconditionally).
		return gatewayDownProceed, ""
	}

	matched, checked := gateway.VerifyProcessIdentity(ctx, runner, psBin, pid)
	switch {
	case checked && matched:
		return gatewayDownProceed, ""
	case checked && !matched:
		return gatewayDownStalePID, fmt.Sprintf(
			"pid %d does not look like a keylatch process (stale PID file) — not sending a signal to it; removing the stale PID file instead.", pid)
	default:
		if force {
			return gatewayDownProceed, fmt.Sprintf(
				"could not verify process identity for pid %d — proceeding anyway because --force was given.", pid)
		}
		return gatewayDownRefuse, fmt.Sprintf(
			"could not verify process identity for pid %d — refusing to signal it on inconclusive evidence. If you have confirmed pid %d is the keylatch gateway, retry with --force, or stop it yourself and remove %s.", pid, pid, pidPath)
	}
}

func newGatewayDownCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "down",
		Short: "Stop the running gateway",
		RunE: func(c *cobra.Command, _ []string) error {
			env := llmcontext.DefaultLookup
			pidPath := paths.GatewayPID(env)
			force, _ := c.Flags().GetBool("force")

			pid, running := gateway.IsRunning(pidPath)
			if !running {
				fmt.Fprintln(c.OutOrStdout(), "gateway: not running (no PID file)")
				return nil
			}

			action, note := resolveGatewayDownAction(c.Context(), pid, pidPath, force, kexec.DefaultRunner, kexec.Resolve("ps"))
			switch action {
			case gatewayDownStalePID:
				fmt.Fprintf(c.ErrOrStderr(), "gateway down: %s\n", note)
				if err := gateway.RemovePID(pidPath); err != nil {
					return fmt.Errorf("gateway down: %w", err)
				}
				return nil
			case gatewayDownRefuse:
				return fmt.Errorf("gateway down: %s", note)
			}
			if note != "" {
				fmt.Fprintf(c.OutOrStdout(), "gateway: %s\n", note)
			}

			if err := gateway.SendTerm(pidPath); err != nil {
				return fmt.Errorf("gateway down: %w", err)
			}
			fmt.Fprintf(c.OutOrStdout(), "gateway: sent SIGTERM to %d\n", pid)
			return nil
		},
	}
	cmd.Flags().Bool("force", false, "signal the PID even when process identity could not be verified")
	return cmd
}

// --- gateway status ---

func newGatewayStatusCmd() *cobra.Command {
	var asJSON bool
	cmd := &cobra.Command{
		Use:   "status",
		Short: "Show gateway running state and effective settings (value-free)",
		RunE: func(c *cobra.Command, _ []string) error {
			env := llmcontext.DefaultLookup
			if asJSON {
				cfg, err := mintPolicyConfig()
				if err != nil {
					return NewPolicyDeny("gateway status: the operator config cannot be read: %v", err)
				}
				_, err = c.OutOrStdout().Write(buildGatewayInfo(cfg, settingsFromConfig(cfg), env).json())
				return err
			}
			pidPath := paths.GatewayPID(env)

			running := false
			pidStr := "n/a"
			if data, err := os.ReadFile(pidPath); err == nil {
				pid := string(data)
				for len(pid) > 0 && (pid[len(pid)-1] == '\n' || pid[len(pid)-1] == ' ') {
					pid = pid[:len(pid)-1]
				}
				pidStr = pid
				if _, err := strconv.Atoi(pid); err == nil {
					_, running = gateway.IsRunning(pidPath)
				}
			}

			state := "stopped"
			if running {
				state = "running"
			}
			fmt.Fprintf(c.OutOrStdout(), "gateway: %s (pid: %s)\n", state, pidStr)

			// Show active token count (value-free).
			tokenPath := paths.GatewayTokens(env)
			toks, _ := token.List(token.ListOpts{}, tokenPath)
			fmt.Fprintf(c.OutOrStdout(), "gateway: active tokens: %d\n", len(toks))
			if gatewayAuditState(env) == "off" {
				fmt.Fprintln(c.OutOrStdout(), "gateway: audit: off (started with --no-audit; credential reads are not recorded)")
			} else {
				fmt.Fprintln(c.OutOrStdout(), "gateway: audit: on")
			}

			return nil
		},
	}
	cmd.Flags().BoolVar(&asJSON, "json", false, "print the effective settings (listen, allow_source, github_mint, proxy listeners, CA fingerprint and certificate) as JSON; no secrets")
	return cmd
}

// isGoRunArtifact returns true when the current executable looks like a
// temporary binary produced by `go run`. Under `go run`, the binary is placed
// in a system temp directory; its path contains the OS temp dir prefix and
// typically a "go-build" or "go-run" segment.
//
// Used to block `gateway --detach` when running via `go run`, where
// re-exec of a temp binary is unsafe (the binary may already be deleted or
// the session tied to the go run invocation).
func isGoRunArtifact() bool {
	exe, err := os.Executable()
	if err != nil {
		return false
	}
	tmp := os.TempDir()
	if tmp == "" {
		return false
	}
	// Normalise separators for comparison.
	return strings.HasPrefix(exe, tmp)
}

// --- gateway logs ---

func newGatewayLogsCmd() *cobra.Command {
	var follow bool
	cmd := &cobra.Command{
		Use:   "logs",
		Short: "Show gateway logs",
		RunE: func(c *cobra.Command, _ []string) error {
			env := llmcontext.DefaultLookup
			logPath := paths.GatewayLog(env)

			f, err := os.Open(logPath)
			if err != nil {
				if os.IsNotExist(err) {
					fmt.Fprintln(c.OutOrStdout(), "gateway: no log file found")
					return nil
				}
				return fmt.Errorf("gateway logs: open %q: %w", logPath, err)
			}
			defer f.Close() //nolint:errcheck // defer close of log file, error non-actionable in read path

			if !follow {
				_, err := io.Copy(c.OutOrStdout(), f)
				return err
			}

			// Tail mode.
			_, _ = io.Copy(c.OutOrStdout(), f)
			sc := bufio.NewScanner(f)
			for {
				for sc.Scan() {
					fmt.Fprintln(c.OutOrStdout(), sc.Text())
				}
				time.Sleep(500 * time.Millisecond)
			}
		},
	}
	cmd.Flags().BoolVar(&follow, "follow", false, "follow log output (tail mode)")
	return cmd
}

// maxDefaultBudget bounds --budget-per-hour and --budget-per-day to a count
// a request budget can hold.
const maxDefaultBudget = 1e9

// defaultRequestBudgets turns --budget-per-hour and --budget-per-day into
// request budgets; a value that is not a whole number of requests rounds up.
// Zero means no default; a negative, NaN or infinite value is an error.
func defaultRequestBudgets(perHour, perDay float64) ([]policy.RequestBudget, error) {
	var out []policy.RequestBudget
	for _, f := range []struct {
		name   string
		value  float64
		window string
	}{{"--budget-per-hour", perHour, "1h"}, {"--budget-per-day", perDay, "24h"}} {
		if math.IsNaN(f.value) || f.value < 0 || f.value > maxDefaultBudget {
			return nil, fmt.Errorf("%s must be a number from 0 to %g, got %g", f.name, maxDefaultBudget, f.value)
		}
		if f.value > 0 {
			out = append(out, policy.RequestBudget{MaxRequests: int(math.Ceil(f.value)), Window: f.window})
		}
	}
	return out, nil
}
