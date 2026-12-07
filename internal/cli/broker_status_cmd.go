package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"text/tabwriter"
	"time"

	"github.com/keylatch/keylatch/internal/broker"
	"github.com/keylatch/keylatch/internal/llmcontext"
	"github.com/spf13/cobra"
)

// brokerStatusGrantRow is a single value-free row in the status table.
// Token values (sk-..., JWT) are NEVER included.
type brokerStatusGrantRow struct {
	Provider      string `json:"provider"`
	ActorHMAC     string `json:"actor_hmac"`
	ScopedTokenID string `json:"scoped_token_id"`
	ExpiresAt     string `json:"expires_at"`
	InsertedAt    string `json:"inserted_at"`
}

// brokerStatusOutput is the full JSON payload for `broker status --json`.
type brokerStatusOutput struct {
	Daemon brokerDaemonStatus     `json:"daemon"`
	Grants []brokerStatusGrantRow `json:"grants"`
	Total  int                    `json:"total"`
}

// newBrokerStatusCmd returns `broker status`.
//
// Table columns: Provider | Actor-HMAC | Scoped-Token-ID | Expires-At | Inserted-At
// Empty state: "No active scoped tokens."
// Without an in-process token cache (the CLI, in-user or system broker) it
// prints the daemon state and exits 0.
// No token value (sk-..., JWT) appears in any output path.
func newBrokerStatusCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "status",
		Short: "Show active scoped tokens (no credential values)",
		Long: `Show whether the system broker serves you (mode: broker) or keys stay in
your own account (mode: in-user), and the daemon's state.

When this process holds the broker's token cache it also lists the active
scoped tokens (Provider | Actor-HMAC | Scoped-Token-ID | Expires-At |
Inserted-At). The cache normally lives in the gateway: 'keylatch gateway
status' shows it. No credential values (sk-..., JWT, etc.) are ever printed.`,
		RunE: func(c *cobra.Command, _ []string) error {
			jsonOut, _ := c.Root().PersistentFlags().GetBool("json")
			if asJSON, _ := c.Flags().GetBool("json"); asJSON {
				jsonOut = true
			}
			daemon := brokerDaemonState(llmcontext.DefaultLookup)
			// Scoped tokens live in the token cache of the process that runs
			// the broker (the gateway); the CLI is never that process.
			var grants []*broker.Grant
			outOfProcess := false
			if daemon.Mode != "broker" {
				var err error
				grants, err = brokerHandleFactory().ListGrants()
				outOfProcess = errors.Is(err, broker.ErrBrokerOutOfProcess)
				if err != nil && !outOfProcess {
					return NewInternalError("list grants: %v", err)
				}
			}
			if daemon.Mode == "broker" || outOfProcess {
				// The system broker or the gateway holds the grants; show the
				// daemon state instead of failing on a cache this process lacks.
				if jsonOut {
					b, err := json.MarshalIndent(brokerStatusOutput{Daemon: daemon, Grants: []brokerStatusGrantRow{}}, "", "  ")
					if err != nil {
						return NewInternalError("marshal broker status: %v", err)
					}
					fmt.Fprintln(c.OutOrStdout(), string(b))
					return nil
				}
				renderBrokerDaemon(c.OutOrStdout(), daemon)
				if daemon.Mode != "broker" {
					fmt.Fprintln(c.OutOrStdout(), "scoped tokens: held by the gateway; 'keylatch gateway status' shows it")
				}
				return nil
			}

			rows := make([]brokerStatusGrantRow, 0, len(grants))
			for _, g := range grants {
				rows = append(rows, brokerStatusGrantRow{
					Provider:      g.Provider,
					ActorHMAC:     g.ActorHMAC,
					ScopedTokenID: g.ScopedTokenID,
					ExpiresAt:     g.ExpiresAt.UTC().Format(time.RFC3339),
					InsertedAt:    g.InsertedAt.UTC().Format(time.RFC3339),
				})
			}

			output := brokerStatusOutput{
				Daemon: daemon,
				Grants: rows,
				Total:  len(rows),
			}

			if jsonOut {
				b, err := json.MarshalIndent(output, "", "  ")
				if err != nil {
					return NewInternalError("marshal broker status: %v", err)
				}
				fmt.Fprintln(c.OutOrStdout(), string(b))
				return nil
			}

			// Table output.
			renderBrokerDaemon(c.OutOrStdout(), daemon)
			if len(rows) == 0 {
				fmt.Fprintln(c.OutOrStdout(), "No active scoped tokens.")
				return nil
			}
			tw := tabwriter.NewWriter(c.OutOrStdout(), 0, 0, 2, ' ', 0)
			fmt.Fprintln(tw, "PROVIDER\tACTOR-HMAC\tSCOPED-TOKEN-ID\tEXPIRES-AT\tINSERTED-AT")
			for _, r := range rows {
				fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n",
					r.Provider, r.ActorHMAC, r.ScopedTokenID, r.ExpiresAt, r.InsertedAt)
			}
			return tw.Flush()
		},
	}
	return cmd
}
