package cli

import (
	"encoding/json"
	"fmt"
	"time"

	"github.com/keylatch/keylatch/internal/connections"
	"github.com/keylatch/keylatch/internal/exitcode"
	"github.com/keylatch/keylatch/internal/llmcontext"
	"github.com/spf13/cobra"
)

// newTestCmd returns the `test` command.
//
// `test` reads a root credential via connections.Test →
// connections.RunTestStrategy → store.Get. This is a value-bearing path.
// LLM session guard: IsLLMSession check at the top of RunE blocks the command
// in LLM sessions with SecurityBlock exit code (exit 2).
func newTestCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "test <connection>",
		Short: "Test a connection's health",
		Args:  cobra.ExactArgs(1),
		RunE: func(c *cobra.Command, args []string) error {
			// value-bearing path — block in LLM sessions.
			// connections.Test reads the root credential to make an HTTP connectivity
			// probe. This must not run in LLM sessions.
			if llmcontext.IsLLMSession(llmcontext.DefaultLookup) {
				fmt.Fprintf(c.ErrOrStderr(), "Error: 'test' reads a credential — blocked in LLM session (exit 2)\n")
				return reported(exitcode.SecurityBlock, nil)
			}

			ctx := c.Context()
			cfg := loadCLIConfig(c)
			store := newDispatchedStore(cfg, llmcontext.DefaultLookup)

			result, err := connections.Test(ctx, args[0], "", "default", store, nil)
			if err != nil {
				fmt.Fprintf(c.ErrOrStderr(), "Error: %v\n", err)
				return reported(exitcode.OperationFailed, err)
			}

			fmt.Fprintf(c.OutOrStdout(), "Status: %s (duration: %s)\n",
				result.Status, result.Duration)

			if result.Cause != "" {
				fmt.Fprintf(c.OutOrStdout(), "Cause: %s\n", result.Cause)
			}
			if result.Status != connections.TestStatusConnected {
				return reported(exitcode.UserError, nil)
			}
			return nil
		},
	}
}

// loadCustomSecretsForDisplay reads the custom-secret rules; they hold no value.
// A broken file is reported on stderr so the rest of the dashboard still renders.

// printCustomSecrets lists custom secrets by name, hosts, injection kind and source.

// gatewayStatusInfo holds gateway running state for the dashboard.

// detectGatewayStatus checks whether the gateway is running by reading the PID file.

// relativeTime returns a human-readable relative time string ("2h ago", "never", etc.).
func relativeTime(t *time.Time) string {
	if t == nil {
		return "never"
	}
	d := time.Since(*t)
	if d < 0 {
		return "just now"
	}
	switch {
	case d < time.Minute:
		return "just now"
	case d < time.Hour:
		return fmt.Sprintf("%dm ago", int(d.Minutes()))
	case d < 24*time.Hour:
		return fmt.Sprintf("%dh ago", int(d.Hours()))
	default:
		return fmt.Sprintf("%dd ago", int(d.Hours()/24))
	}
}

// printStatusDashboard renders the system dashboard in human-readable form.

// newDescribeCmd returns the `describe` command.
func newDescribeCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "describe <connection-or-provider>",
		Short: "Describe a connection or provider template (no values)",
		Args:  cobra.ExactArgs(1),
		RunE: func(c *cobra.Command, args []string) error {
			ctx := c.Context()
			cfg := loadCLIConfig(c)
			store := newDispatchedStore(cfg, llmcontext.DefaultLookup)

			tmpl, masked, err := connections.Describe(ctx, args[0], store)
			if err != nil {
				fmt.Fprintf(c.ErrOrStderr(), "Error: %v\n", err)
				return reported(exitcode.OperationFailed, err)
			}

			var conn *connections.Connection
			if lc, lcErr := connections.Load(ctx, "default", tmpl.Provider, store); lcErr == nil {
				conn = lc
			}

			useJSON, _ := c.Flags().GetBool("json")
			if useJSON {
				out := map[string]interface{}{
					"template":      tmpl,
					"masked_fields": masked,
				}
				if conn != nil {
					out["class"] = conn.Class
					out["local_only"] = conn.LocalOnly
				}
				data, _ := json.Marshal(out)
				fmt.Fprintln(c.OutOrStdout(), string(data))
				return nil
			}

			fmt.Fprintf(c.OutOrStdout(), "Provider:     %s\n", tmpl.Provider)
			fmt.Fprintf(c.OutOrStdout(), "Display Name: %s\n", tmpl.DisplayName)
			fmt.Fprintf(c.OutOrStdout(), "Category:     %s\n", tmpl.Category)
			fmt.Fprintf(c.OutOrStdout(), "Auth Flow:    %s\n", tmpl.AuthFlow)
			fmt.Fprintf(c.OutOrStdout(), "Runtime:      %s\n", tmpl.RuntimeSupport.Preferred)
			if conn != nil && conn.Class != "" {
				fmt.Fprintf(c.OutOrStdout(), "Class:        %s\n", conn.Class)
			}
			fmt.Fprintln(c.OutOrStdout(), "\nSecret Fields (masked):")
			for name, val := range masked {
				if conn != nil && conn.LocalOnly[name] != "" {
					fmt.Fprintf(c.OutOrStdout(), "  %s: %s (local-only: %s)\n", name, val, conn.LocalOnly[name])
					continue
				}
				fmt.Fprintf(c.OutOrStdout(), "  %s: %s\n", name, val)
			}
			fmt.Fprintln(c.OutOrStdout(), "\nCapabilities:")
			for _, cap := range tmpl.Capabilities {
				fmt.Fprintf(c.OutOrStdout(), "  - %s: %s\n", cap.Name, cap.Description)
			}
			return nil
		},
	}
}
