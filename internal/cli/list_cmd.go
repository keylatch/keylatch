package cli

import (
	"encoding/json"
	"fmt"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/keylatch/keylatch/internal/backend/dispatch"
	"github.com/keylatch/keylatch/internal/config"
	"github.com/keylatch/keylatch/internal/connections"
	"github.com/keylatch/keylatch/internal/customsecret"
	"github.com/keylatch/keylatch/internal/exitcode"
	"github.com/keylatch/keylatch/internal/llmcontext"
	"github.com/keylatch/keylatch/internal/paths"
	"github.com/keylatch/keylatch/internal/registry"
	"github.com/keylatch/keylatch/internal/runtime"
	"github.com/keylatch/keylatch/internal/vault"
	"github.com/spf13/cobra"
)

// usableReason returns ("yes", "") when the connection can be used in the current session,
// or ("no", reason) when it cannot.
// LLM sessions may only use gateway modes; non-LLM sessions may use any mode.
func usableReason(conn connections.Connection, isLLM bool) (usable string, reason string) {
	tmpl, err := registry.Get(conn.Provider)
	if err != nil {
		return "no", "unknown-provider"
	}
	// Check if any supported mode is usable in this session.
	for _, m := range tmpl.RuntimeSupport.Supported {
		rm := runtime.RuntimeMode(m)
		if isLLM {
			// LLM sessions can only use gateway/brokered modes.
			if allowedInLLMSession[rm] {
				return "yes", ""
			}
		} else {
			return "yes", ""
		}
	}
	if isLLM {
		return "no", "llm-session"
	}
	return "no", "no-gateway"
}

// connectionExpiries maps each provider to the earliest expiry among its
// stored fields. It reads metadata only, never a value.
func connectionExpiries(c *cobra.Command, cfg config.Config, env llmcontext.Lookup) map[string]time.Time {
	out := map[string]time.Time{}
	metas, err := vault.ListMeta(c.Context(), "", cfg, env)
	if err != nil {
		return out
	}
	for _, m := range metas {
		if m.ExpiresAt == nil {
			continue
		}
		parts := strings.Split(m.Path, "/")
		if len(parts) < 3 {
			continue
		}
		provider := parts[2]
		if cur, ok := out[provider]; !ok || m.ExpiresAt.Before(cur) {
			out[provider] = *m.ExpiresAt
		}
	}
	return out
}

func expiryColumn(t time.Time, ok bool) string {
	switch {
	case !ok:
		return "never"
	case t.Before(time.Now()):
		return t.Format("2006-01-02") + " (expired)"
	}
	return t.Format("2006-01-02")
}

// newConnectionListCmd lists connections with their status, expiry and usability.
// Output is metadata only: no credential values.
func newConnectionListCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "list",
		Short: "List connections with their status and expiry",
		Long: `List the connections Keylatch holds, including custom secrets: provider, account,
status, when each was last tested, when its credential expires and whether it
is usable in this session. Only metadata is shown, never a value.`,
		Example: `  keylatch connection list
  keylatch connection list --json`,
		Args: cobra.NoArgs,
		RunE: func(c *cobra.Command, args []string) error {
			ctx := c.Context()
			cfg := loadCLIConfig(c)
			env := llmcontext.DefaultLookup
			useJSON, _ := c.Flags().GetBool("json")

			store := newDispatchedStore(cfg, env)
			statuses, err := connections.Status(ctx, connections.StatusOptions{
				Namespace: "default",
			}, store)
			if err != nil {
				fmt.Fprintf(c.ErrOrStderr(), "Error: %v\n", err)
				return reported(exitcode.UserError, err)
			}
			customs, _ := customsecret.Load(paths.CustomSecrets(env))
			expiries := connectionExpiries(c, cfg, env)
			// With the broker, expiry comes with each connection's record.
			for _, s := range statuses {
				if at := s.Connection.ExpiresAt; at != nil {
					if cur, ok := expiries[s.Connection.Provider]; !ok || at.Before(cur) {
						expiries[s.Connection.Provider] = *at
					}
				}
			}

			b, bErr := dispatch.Select(ctx, cfg, env)
			backendName := "unknown"
			if bErr == nil {
				backendName = b.Name()
			}

			isLLM := llmcontext.IsLLMSession(env)

			if useJSON {
				type listEntry struct {
					Provider  string `json:"provider"`
					Account   string `json:"account"`
					Status    string `json:"status"`
					Usable    string `json:"usable"`
					Reason    string `json:"reason,omitempty"`
					ExpiresAt string `json:"expires_at,omitempty"`
					Custom    bool   `json:"custom,omitempty"`
				}
				out := make([]listEntry, 0, len(statuses)+len(customs))
				for _, s := range statuses {
					u, r := usableReason(s.Connection, isLLM)
					e := listEntry{
						Provider: s.Connection.Provider,
						Account:  s.Connection.Account,
						Status:   string(s.Connection.Status),
						Usable:   u,
						Reason:   r,
					}
					if t, ok := expiries[s.Connection.Provider]; ok {
						e.ExpiresAt = t.Format(time.RFC3339)
					}
					out = append(out, e)
				}
				for _, s := range customs {
					out = append(out, listEntry{Provider: s.Name, Status: "custom", Usable: "yes", Custom: true})
				}
				_ = json.NewEncoder(c.OutOrStdout()).Encode(out)
				return nil
			}

			if len(statuses) == 0 && len(customs) == 0 {
				fmt.Fprintln(c.OutOrStdout(), "No connections yet — run `keylatch connection add <provider>`")
				return nil
			}

			w := tabwriter.NewWriter(c.OutOrStdout(), 0, 0, 3, ' ', 0)
			fmt.Fprintf(w, "PROVIDER\tACCOUNT\tSTATUS\tLAST USED\tEXPIRES\tUSABLE\n")
			for _, s := range statuses {
				lastUsed := relativeTime(s.Connection.LastTested)
				u, r := usableReason(s.Connection, isLLM)
				usableCol := u
				if r != "" {
					usableCol = u + " (" + r + ")"
				}
				t, ok := expiries[s.Connection.Provider]
				fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\n",
					s.Connection.Provider,
					s.Connection.Account,
					s.Connection.Status,
					lastUsed,
					expiryColumn(t, ok),
					usableCol,
				)
			}
			for _, s := range customs {
				fmt.Fprintf(w, "%s\t-\tcustom\t-\tnever\tyes\n", s.Name)
			}
			w.Flush() //nolint:errcheck // non-critical output error

			fmt.Fprintln(c.OutOrStdout())
			fmt.Fprintf(c.OutOrStdout(), "%d connections (%s backend)\n", len(statuses)+len(customs), backendName)
			fmt.Fprintln(c.OutOrStdout())
			fmt.Fprintln(c.OutOrStdout(), "  keylatch connection test <provider>   verify a connection works")
			fmt.Fprintln(c.OutOrStdout(), "  keylatch connection show <provider>   show what's stored")
			return nil
		},
	}
	cmd.Flags().Bool("json", false, "output as JSON")
	return cmd
}
