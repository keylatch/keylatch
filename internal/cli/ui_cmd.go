// Package cli — UI subcommand.
package cli

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"syscall"

	"github.com/keylatch/keylatch/internal/connections"
	"github.com/keylatch/keylatch/internal/exitcode"
	"github.com/keylatch/keylatch/internal/gatewayctl"
	"github.com/keylatch/keylatch/internal/llmcontext"
	"github.com/keylatch/keylatch/internal/presence"
	"github.com/keylatch/keylatch/internal/ui"
	"github.com/spf13/cobra"
	"golang.org/x/term"
)

// stdoutIsTTY reports whether stdout is a terminal. Replaced in tests.
var stdoutIsTTY = func() bool { return term.IsTerminal(int(os.Stdout.Fd())) }

// newUICmd returns the `keylatch ui` subcommand.
func newUICmd() *cobra.Command {
	var (
		port           int
		demo           bool
		noOpen         bool
		unsafeBindAll  bool
		insecureListen bool
		listenAddr     string
		scopeStr       string
	)

	cmd := &cobra.Command{
		Use:   "ui",
		Short: "Start the local browser UI for keylatch",
		Long: `Start a local HTTP server that serves the keylatch browser UI.

The server binds only to 127.0.0.1 by default. A one-time bootstrap URL is
handed to the OS browser opener and shown when stdout is a terminal; opening
it exchanges the token for a session cookie and redirects to the main UI.
The default scope is read; any wider scope needs a human to approve at a
terminal.

Container reachability: --listen (or KEYLATCH_UI_LISTEN) selects a
non-loopback bind address, e.g. for Docker port-forwarding. The UI serves
plain HTTP, so a non-loopback bind also needs --insecure-listen; without it
the command exits with a usage error. It is still refused outright in LLM
sessions (see below). Requests must name the address in the Host header:
127.0.0.1, localhost, [::1] and the --listen host are accepted, anything
else is refused. Recommended container
usage: -e KEYLATCH_UI_LISTEN=0.0.0.0:7890 with --insecure-listen.

Security notes:
  - When CLAUDECODE=1 (or any LLM session signal) is set, the scope is
    locked to status-only and write endpoints are not mounted (return 404).
  - --unsafe-bind-all and --listen/KEYLATCH_UI_LISTEN are both ignored in
    LLM sessions — non-loopback binds are refused unconditionally.
  - --scope=token-minting must be explicitly requested for token minting.
  - The URL is never printed to a non-terminal stdout.`,
		RunE: func(c *cobra.Command, _ []string) error {
			env := llmcontext.DefaultLookup
			isLLM := llmcontext.IsLLMSession(env)

			// Parse scope.
			scope, err := ui.ParseScope(scopeStr)
			if err != nil {
				return fmt.Errorf("ui: --scope: %w", err)
			}

			// bindEnv is used only to resolve the bind address (KEYLATCH_UI_LISTEN
			// lookup below). It must NOT replace env: opts.Env below is passed to
			// ui.New(), which re-derives IsLLMSession from it — swapping in a
			// no-op lookup there would incorrectly flip that check to "not an LLM
			// session" and defeat the fail-closed guarantee (New() also enforces
			// this independently, but the CLI's own messaging must stay accurate).
			bindEnv := env

			// LLM session ceiling: override scope to status-only.
			if isLLM {
				if scope > ui.ScopeStatusOnly {
					fmt.Fprintln(c.ErrOrStderr(), "ui: LLM session detected — scope locked to status-only")
				}
				scope = ui.ScopeStatusOnly
				if unsafeBindAll {
					fmt.Fprintln(c.ErrOrStderr(), "ui: LLM session detected — --unsafe-bind-all ignored")
					unsafeBindAll = false
				}
				if listenAddr != "" || env(ui.EnvListenKey) != "" {
					fmt.Fprintln(c.ErrOrStderr(), "ui: LLM session detected — --listen/KEYLATCH_UI_LISTEN ignored")
					listenAddr = ""
					// New() refuses any non-loopback bind in an LLM session
					// regardless; suppress the env-var lookup here purely so the
					// address we print/attempt to bind is 127.0.0.1, matching the
					// message above.
					bindEnv = func(string) string { return "" }
				}
			}

			if scope > ui.ScopeStatusOnly {
				if _, err := requirePresence(c.Context(), presence.ActionUIAdmin, "Open the local UI with %s scope", scope); err != nil {
					return err
				}
			}
			// Without a terminal the one-time URL has no safe place to go but the
			// browser opener, which --no-open turns off.
			if noOpen && !stdoutIsTTY() {
				return NewSecurityBlock("ui: --no-open needs a terminal to show the one-time URL; stdout is not a terminal")
			}

			bind, allowExternalBind, bindErr := resolveAndValidateUIBindAddr(port, listenAddr, unsafeBindAll, bindEnv)
			if bindErr != nil {
				fmt.Fprintf(c.ErrOrStderr(), "ui: %v\n", bindErr)
				os.Exit(exitcode.UserError)
			}
			unsafeBindAll = unsafeBindAll || allowExternalBind
			if err := requireInsecureListen(bind, insecureListen); err != nil {
				return err
			}

			// Generate signing key.
			signingKey := make([]byte, 32)
			if _, err := rand.Read(signingKey); err != nil {
				return fmt.Errorf("ui: generate signing key: %w", err)
			}

			// Generate IPC secret for POST /v1/receipts.
			ipcSecretRaw := make([]byte, 32)
			if _, err := rand.Read(ipcSecretRaw); err != nil {
				return fmt.Errorf("ui: generate IPC secret: %w", err)
			}
			ipcSecret := hex.EncodeToString(ipcSecretRaw)

			opts := ui.ServerOptions{
				Bind:              bind,
				SigningKey:        signingKey,
				Scope:             scope,
				Demo:              demo,
				AllowExternalBind: unsafeBindAll,
				Env:               env,
				IPCSecret:         ipcSecret,
				Gateway: func(env llmcontext.Lookup, store connections.Store) ui.GatewayControl {
					return gatewayctl.New(gatewayctl.Options{Env: env, Store: store,
						SigningKey:   func(create bool) ([]byte, error) { return LoadGatewaySigningKey(env, create) },
						EnsurePolicy: func() error { return EnsureDefaultPolicy(env) },
						Record:       RecordAuditEvent})
				},
			}

			srv, err := ui.New(opts)
			if err != nil {
				return fmt.Errorf("ui: %w", err)
			}

			// The URL carries the session bootstrap token. Anything that can read
			// stdout (a pipe, a tool call's captured output) could open the
			// session, so only a terminal sees it; otherwise it goes straight to
			// the OS browser opener.
			bootstrapURL := srv.BootstrapURL()
			if stdoutIsTTY() {
				fmt.Fprintf(c.OutOrStdout(), "keylatch ui: open this URL in your browser:\n\n  %s\n\n", bootstrapURL)
			} else {
				fmt.Fprintln(c.OutOrStdout(), "keylatch ui: stdout is not a terminal, so the one-time URL goes only to the browser opener")
			}

			if !noOpen {
				// Attempt to open browser (best-effort; ignore errors).
				_ = openBrowser(bootstrapURL)
			}

			if demo {
				fmt.Fprintln(c.OutOrStdout(), "keylatch ui: demo mode — using sample data")
			}
			if isLLM {
				fmt.Fprintln(c.OutOrStdout(), "keylatch ui: scope=status-only (LLM session)")
			}

			ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
			defer cancel()

			fmt.Fprintf(c.OutOrStdout(), "keylatch ui: listening on %s\n", bind)
			return srv.Serve(ctx)
		},
	}

	cmd.Flags().IntVar(&port, "port", 7890, "port to listen on")
	cmd.Flags().BoolVar(&demo, "demo", false, "run in demo mode with sample data")
	cmd.Flags().BoolVar(&noOpen, "no-open", false, "do not attempt to open browser automatically")
	cmd.Flags().BoolVar(&unsafeBindAll, "unsafe-bind-all", false, "bind to 0.0.0.0 (non-LLM sessions only)")
	cmd.Flags().BoolVar(&insecureListen, "insecure-listen", false, "allow a non-loopback bind; the UI serves plain HTTP, so the session cookie crosses the network in cleartext")
	cmd.Flags().StringVar(&listenAddr, "listen", "", "explicit non-loopback bind address, e.g. 0.0.0.0:7890 (Docker; non-LLM sessions only; overrides KEYLATCH_UI_LISTEN)")
	cmd.Flags().StringVar(&scopeStr, "scope", "read", "session scope: read|setup|admin|token-minting (anything above read needs a human at a terminal)")

	return cmd
}

// resolveAndValidateUIBindAddr wraps ui.ResolveBindAddr with the same
// validateHostPort check used for KEYLATCH_GATEWAY_ADDR/KEYLATCH_PROXY_ADDR
// (docker-server-security hardening), so a malformed --listen/
// KEYLATCH_UI_LISTEN value produces a clean exitcode.UserError message here
// instead of a raw net.Listen error surfacing later inside ui.New()/Serve().
//
// Kept as a standalone, side-effect-free function (rather than inlined in
// RunE) so it can be unit tested without starting a real server.
func resolveAndValidateUIBindAddr(port int, listenAddr string, unsafeBindAll bool, bindEnv llmcontext.Lookup) (bind string, allowExternal bool, err error) {
	bind, allowExternal = ui.ResolveBindAddr(port, listenAddr, unsafeBindAll, bindEnv)
	if err := validateHostPort(bind); err != nil {
		return "", false, err
	}
	return bind, allowExternal, nil
}

// requireInsecureListen refuses a non-loopback bind unless the operator opted
// in with --insecure-listen. The UI server has no TLS, so every non-loopback
// bind sends the session cookie and the CSRF token in cleartext.
func requireInsecureListen(bind string, insecureListen bool) error {
	if ui.IsLoopbackBind(bind) || insecureListen {
		return nil
	}
	return NewUsageError("ui: %s is not a loopback address and the UI serves plain HTTP; pass --insecure-listen to accept a cleartext session cookie on the network", bind)
}

// openBrowser attempts to open url in the system browser. Best-effort.
func openBrowser(url string) error {
	candidates := []string{"open", "xdg-open"}
	for _, bin := range candidates {
		c := exec.Command(bin, url) //nolint:gosec // url is our own server URL
		c.Stdout = nil
		c.Stderr = nil
		if err := c.Start(); err == nil {
			// Reap in background so we don't block.
			go func() { _ = c.Wait() }()
			return nil
		}
	}
	// Windows fallback.
	c := exec.Command("cmd", "/c", "start", url) //nolint:gosec
	_ = c.Start()
	return nil
}

// Approve/deny stubs — wired to root from ui_cmd_stubs.go.

// newUIRecipesCmd returns the `keylatch recipes` command with common usage patterns.
func newUIRecipesCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "recipes",
		Short: "Show common keylatch usage recipes",
		RunE: func(c *cobra.Command, _ []string) error {
			w := c.OutOrStdout()
			fmt.Fprintln(w, "Common recipes:")
			fmt.Fprintln(w)
			fmt.Fprintln(w, "  Run a command with credentials injected:")
			fmt.Fprintln(w, "    keylatch run openrouter -- curl https://api.openrouter.ai/...")
			fmt.Fprintln(w)
			fmt.Fprintln(w, "  Connect a provider:")
			fmt.Fprintln(w, "    keylatch connect openrouter")
			fmt.Fprintln(w)
			fmt.Fprintln(w, "  Check health:")
			fmt.Fprintln(w, "    keylatch doctor")
			fmt.Fprintln(w)
			fmt.Fprintln(w, "  Install agent guard:")
			fmt.Fprintln(w, "    keylatch install-guard claude-code")
			fmt.Fprintln(w)
			fmt.Fprintln(w, "  Start the gateway:")
			fmt.Fprintln(w, "    keylatch gateway up")
			return nil
		},
	}
}
