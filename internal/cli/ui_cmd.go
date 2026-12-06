// Package cli — UI subcommand.
package cli

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"html"
	"net/url"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"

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
opened in the browser through a short-lived private page, so it never appears
on a command line, and is shown when stdout is a terminal; opening
it exchanges the token for a session cookie and a session proof that only that
browser tab holds, then opens the main UI. A tab opened by hand has no proof:
run keylatch ui again to sign in. The default scope is read; any wider scope
needs a human to approve at a terminal.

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
				return reported(exitcode.UserError, bindErr)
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

			opts := ui.ServerOptions{
				Bind:              bind,
				SigningKey:        signingKey,
				Scope:             scope,
				Demo:              demo,
				AllowExternalBind: unsafeBindAll,
				Env:               env,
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
				cleanup, _ := openBrowser(bootstrapURL)
				defer cleanup()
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

// bootstrapPageTTL is how long the launch page stays on disk for the browser
// to read it. Replaced in tests.
var bootstrapPageTTL = 30 * time.Second

// openBrowser opens the one-time bootstrap URL in the system browser without
// putting it on any command line, where every local user could read it. The
// URL goes into a launch page in a private directory that redirects to it, and
// the opener gets only that page's file URL. The returned cleanup removes the
// page at once; it is also removed after bootstrapPageTTL. Best-effort: a
// failure leaves nothing behind and the URL is still on the terminal.
func openBrowser(bootstrapURL string) (cleanup func(), err error) {
	cleanup = func() {}
	cacheDir, err := os.UserCacheDir()
	if err != nil {
		return cleanup, err
	}
	parent := filepath.Join(cacheDir, "keylatch")
	if err := os.MkdirAll(parent, 0o700); err != nil {
		return cleanup, err
	}
	dir, err := os.MkdirTemp(parent, "ui-")
	if err != nil {
		return cleanup, err
	}
	remove := func() { _ = os.RemoveAll(dir) }
	page := filepath.Join(dir, "open.html")
	f, err := os.OpenFile(page, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		remove()
		return cleanup, err
	}
	_, werr := f.WriteString(bootstrapPage(bootstrapURL))
	if cerr := f.Close(); werr == nil {
		werr = cerr
	}
	if werr != nil {
		remove()
		return cleanup, werr
	}

	p := filepath.ToSlash(page)
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	pageURL := (&url.URL{Scheme: "file", Path: p}).String()

	var c *exec.Cmd
	switch runtime.GOOS {
	case "darwin":
		c = exec.Command("open", pageURL)
	case "windows":
		c = exec.Command("rundll32", "url.dll,FileProtocolHandler", pageURL)
	default:
		c = exec.Command("xdg-open", pageURL)
	}
	if err := c.Start(); err != nil {
		remove()
		return cleanup, err
	}
	done := make(chan struct{})
	go func() { _ = c.Wait(); close(done) }()
	timer := time.AfterFunc(bootstrapPageTTL, remove)
	return func() {
		timer.Stop()
		// Let the opener finish reading the page before it goes.
		select {
		case <-done:
		case <-time.After(5 * time.Second):
		}
		remove()
	}, nil
}

// bootstrapPage is a self-contained page with no external resources that
// sends the browser on to the bootstrap URL.
func bootstrapPage(target string) string {
	js, _ := json.Marshal(target)
	return `<!doctype html><html><head><meta charset="utf-8"><meta name="referrer" content="no-referrer">` +
		`<meta http-equiv="refresh" content="0;url=` + html.EscapeString(target) + `">` +
		`<title>Keylatch</title></head><body><p>Opening Keylatch…</p>` +
		`<script>location.replace(` + string(js) + `)</script></body></html>`
}

// Approve/deny stubs — wired to root from ui_cmd_stubs.go.
