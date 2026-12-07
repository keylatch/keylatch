package cli

// egress_cmd.go implements `keylatch gateway egress serve` and `keylatch gateway egress inspect`.

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os/signal"
	"runtime"
	"strings"
	"syscall"
	"time"

	"github.com/spf13/cobra"

	"github.com/keylatch/keylatch/internal/audit"
	"github.com/keylatch/keylatch/internal/egress/session"
	"github.com/keylatch/keylatch/internal/llmcontext"
)

func newEgressCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "egress",
		Short: "Run and inspect per-job egress sessions",
		Long: `An egress session gives one job a network path with an allowlist, a lifetime
and a credential cap. Allowlisted hosts get an opaque tunnel; hosts a provider
binding names get their placeholder swapped for the real credential. The job
reaches the session only through a unix socket.`,
		Example: `  keylatch gateway egress serve --policy /etc/keylatch/egress.yaml --listen unix:/run/keylatch/job.sock --control unix:/run/keylatch/job-control.sock
  keylatch gateway egress inspect --control unix:/run/keylatch/job-control.sock`,
	}
	cmd.AddCommand(newEgressServeCmd(), newEgressInspectCmd())
	return cmd
}

func newEgressServeCmd() *cobra.Command {
	var policyPath, listen, control string
	cmd := &cobra.Command{
		Use:   "serve --policy <file> --listen unix:<path> --control unix:<path>",
		Short: "Serve one egress session until it ends",
		Long: `Read the policy file, open the session and serve it in the foreground, for a
service manager to supervise. The job's connections arrive on --listen; the
supervisor reads stats, switches the allowlist and closes the session on
--control. The session ends at its TTL, on a close request, on SIGINT or
SIGTERM, or when a placeholder or decoy is sent where it must not go.

One JSON line with the session id and expiry is printed when the sockets are
ready, and the final stats document when the session ends. The session
refuses to start without an audit log. Exit status is 3 when the session was
suspended. Needs Linux or macOS.`,
		Example: `  keylatch gateway egress serve --policy /etc/keylatch/egress.yaml --listen unix:/run/keylatch/job.sock --control unix:/run/keylatch/job-control.sock`,
		Args:    cobra.NoArgs,
		RunE: func(c *cobra.Command, _ []string) error {
			if runtime.GOOS == "windows" {
				return NewRuntimeNotAvailable("egress serve needs Linux or macOS")
			}
			listenPath, err := unixSocketFlag("--listen", listen)
			if err != nil {
				return err
			}
			controlPath, err := unixSocketFlag("--control", control)
			if err != nil {
				return err
			}
			if listenPath == controlPath {
				return NewUsageError("egress serve: --listen and --control must be different sockets")
			}
			if policyPath == "" {
				return NewUsageError("egress serve: --policy is required")
			}
			pol, err := session.LoadPolicy(policyPath, session.LoadOptions{CredentialsDir: llmcontext.DefaultLookup("CREDENTIALS_DIRECTORY")})
			if err != nil {
				return NewUsageError("egress serve: %v", err)
			}
			l, cleanup, err := requireAuditLogger("egress serve")
			if err != nil {
				return err
			}
			defer cleanup()

			// Signals count from here on, so one during start-up still removes the sockets.
			ctx, stop := signal.NotifyContext(c.Context(), syscall.SIGINT, syscall.SIGTERM)
			defer stop()
			srv, err := session.New(session.Options{Policy: pol, Listen: listenPath, Control: controlPath, Audit: audit.AsEmitter(l)})
			if err != nil {
				// The flags and the policy already passed, so what is left is the host: sockets, credential files, audit.
				return NewRuntimeNotAvailable("egress serve: %v", err)
			}
			out := c.OutOrStdout()
			if err := writeJSONLine(out, map[string]any{"event": "ready", "session": srv.ID(), "expires_at": srv.ExpiresAt()}); err != nil {
				srv.Close("output closed")
				return err
			}
			stats := srv.Serve(ctx)
			if err := writeJSONLine(out, stats); err != nil {
				return err
			}
			if stats.State == session.StateSuspended {
				return NewPolicyDeny("egress serve: the session was suspended after a placeholder or decoy was sent where it must not go")
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&policyPath, "policy", "", "policy file (YAML or JSON)")
	cmd.Flags().StringVar(&listen, "listen", "", "unix:<path> the job's connections arrive on")
	cmd.Flags().StringVar(&control, "control", "", "unix:<path> of the control socket")
	return cmd
}

func newEgressInspectCmd() *cobra.Command {
	var control, check string
	var resolve, policy bool
	cmd := &cobra.Command{
		Use:   "inspect --control unix:<path> [--check <host[:port]> [--resolve]] [--policy]",
		Short: "Print a running egress session's stats, policy or a host check as JSON",
		Long: `Ask a running session on its control socket. By default it prints the stats
document. With --policy it prints the policy in force: the allowlist, the hosts
that get a credential, the lifetime and the blocked ranges. With --check it
prints what a connection to host[:port] would meet; --resolve adds the
session's own name resolution and the blocked addresses, without connecting.`,
		Example: `  keylatch gateway egress inspect --control unix:/run/keylatch/job-control.sock
  keylatch gateway egress inspect --control unix:/run/keylatch/job-control.sock --policy
  keylatch gateway egress inspect --control unix:/run/keylatch/job-control.sock --check registry.npmjs.org --resolve`,
		Args: cobra.NoArgs,
		RunE: func(c *cobra.Command, _ []string) error {
			path, err := unixSocketFlag("--control", control)
			if err != nil {
				return err
			}
			if check != "" && policy {
				return NewUsageError("egress inspect: --check and --policy are separate questions")
			}
			if resolve && check == "" {
				return NewUsageError("egress inspect: --resolve goes with --check")
			}
			req, result := session.Request{Method: session.MethodStats}, any(&session.Stats{})
			switch {
			case check != "":
				req, result = session.Request{Method: session.MethodCheck, Host: check, Resolve: resolve}, &session.CheckReply{}
			case policy:
				req, result = session.Request{Method: session.MethodPolicy}, &session.PolicyView{}
			}
			ctx, cancel := context.WithTimeout(c.Context(), 30*time.Second)
			defer cancel()
			resp, err := session.Call(ctx, path, req)
			if err != nil {
				return NewBackendUnavailable("egress inspect: %v", err)
			}
			if err := resp.Decode(result); err != nil {
				return fmt.Errorf("egress inspect: %w", err)
			}
			enc := json.NewEncoder(c.OutOrStdout())
			enc.SetIndent("", "  ")
			return enc.Encode(result)
		},
	}
	cmd.Flags().StringVar(&control, "control", "", "unix:<path> of the session's control socket")
	cmd.Flags().StringVar(&check, "check", "", "host[:port] to check against the policy")
	cmd.Flags().BoolVar(&resolve, "resolve", false, "with --check, resolve the name and report blocked addresses")
	cmd.Flags().BoolVar(&policy, "policy", false, "print the policy in force")
	return cmd
}

// unixSocketFlag reads a "unix:<path>" flag value.
func unixSocketFlag(flag, v string) (string, error) {
	path, ok := strings.CutPrefix(v, "unix:")
	if !ok || path == "" {
		return "", NewUsageError("%s must be unix:<path>", flag)
	}
	return path, nil
}

func writeJSONLine(w io.Writer, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	if _, err := w.Write(append(b, '\n')); err != nil {
		return fmt.Errorf("egress serve: %w", err)
	}
	return nil
}
