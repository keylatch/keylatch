package cli

import (
	"encoding/json"
	"fmt"
	"text/tabwriter"

	"github.com/keylatch/keylatch/internal/control"
	"github.com/keylatch/keylatch/internal/gateway"
	"github.com/keylatch/keylatch/internal/llmcontext"
	"github.com/keylatch/keylatch/internal/paths"
	"github.com/spf13/cobra"
)

// ModeEntry describes a single keylatch runtime mode for JSON and table output.
//
// Added Available, Reason, and Fix fields (§13.7).
type ModeEntry struct {
	Name          string `json:"name"`
	Available     bool   `json:"available"`
	UseWhen       string `json:"use_when"`
	SecurityLevel string `json:"security_level"`
	Requires      string `json:"requires"`
	Reason        string `json:"reason,omitempty"` // non-empty when !Available
	Fix           string `json:"fix,omitempty"`    // actionable hint when !Available
}

// mintedMode is listed for reference only: no connection is served with
// --runtime minted, so it never counts as a mode that should be available.
const mintedMode = "minted"

// newModesCmd returns the `keylatch help modes` command.
// It is a read-only informational command — no side effects.
//
// Added --json flag directly on the command (not just global root flag),
// AVAILABLE and FIX columns.
func newModesCmd() *cobra.Command {
	var jsonOut bool

	cmd := &cobra.Command{
		Use:     "modes",
		Short:   "List available runtime modes",
		GroupID: "daily",
		Long: `List the runtime modes keylatch supports for credential injection.

For most users: the mode the connection template picks is what you want; --runtime overrides it.
Use 'keylatch doctor <provider>' for a per-provider recommendation.

Exits non-zero if any mode that can be served is unavailable. minted is
listed for reference: --runtime minted is refused, and minted credentials are
served through placeholder sessions.`,
		RunE: func(c *cobra.Command, _ []string) error {
			// Determine if the gateway is currently running by checking the PID file.
			env := llmcontext.DefaultLookup
			pidPath := paths.GatewayPID(env)
			_, gatewayRunning := gatewayLiveness(pidPath)

			// The placeholder, adapter and contained runtimes are served by keylatchd.
			_, daemonErr := control.NewClient(env)
			daemonRunning := daemonErr == nil

			// entry builds a mode that is available when its server runs.
			entry := func(name, useWhen, level, requires string, available bool, reason, fix string) ModeEntry {
				e := ModeEntry{Name: name, UseWhen: useWhen, SecurityLevel: level, Requires: requires, Available: available}
				if !available {
					e.Reason, e.Fix = reason, fix
				}
				return e
			}
			modes := []ModeEntry{
				entry("gateway",
					"API-key HTTP services; the child gets a session token for the gateway, and SDKs reach it through their base URL variable.",
					"High — credentials never leave keylatch",
					"keylatch gateway up", gatewayRunning, "gateway not running", "keylatch gateway up"),
				entry("placeholder",
					"Tools with no base-URL setting (git over https, gh, npm, pip, cargo, docker); the child holds placeholders keylatchd replaces toward the connection's own hosts.",
					"High — the real value never reaches the child",
					"keylatchd serve", daemonRunning, "keylatchd not running", "keylatchd serve"),
				entry("adapter",
					"Non-HTTP protocols and credential helpers (Postgres, MySQL, Redis, git credential, ssh-agent, docker credential); keylatchd authenticates upstream.",
					"High — the real value never reaches the child",
					"keylatchd serve", daemonRunning, "keylatchd not running", "keylatchd serve"),
				entry(mintedMode,
					"Not served: --runtime minted is refused. Minted credentials (GitHub App, GCP, Azure, OAuth refresh) are served through placeholder sessions: keylatchd mints and renews the token, and the command holds a placeholder.",
					"High — the real token never reaches the command",
					"keylatchd serve", false, "--runtime minted is refused; minted credentials are served through placeholder sessions",
					"run without --runtime, or with --runtime placeholder, while keylatchd serve runs"),
				entry("contained",
					"The command must stay inside a sandbox (no direct network, host files or other processes); the child holds placeholders keylatchd replaces toward the connection's own hosts; only with --runtime contained, policy and approval.",
					"High — the real value never reaches the child, which runs sandboxed",
					"keylatchd serve", daemonRunning, "keylatchd not running", "keylatchd serve"),
			}

			// Determine exit code: non-zero if any mode is unavailable.
			anyUnavailable := false
			for _, m := range modes {
				if !m.Available && m.Name != mintedMode {
					anyUnavailable = true
					break
				}
			}

			// Also check global --json flag for backward compatibility.
			useGlobalJSON, _ := c.Root().PersistentFlags().GetBool("json")
			if jsonOut || useGlobalJSON {
				out, err := json.MarshalIndent(map[string]any{
					"_schema": "v1",
					"modes":   modes,
				}, "", "  ")
				if err != nil {
					return err
				}
				fmt.Fprintln(c.OutOrStdout(), string(out))
				if anyUnavailable {
					return fmt.Errorf("one or more runtime modes are unavailable")
				}
				return nil
			}

			tw := tabwriter.NewWriter(c.OutOrStdout(), 0, 0, 2, ' ', 0)
			fmt.Fprintln(tw, "MODE\tAVAILABLE\tUSE WHEN\tFIX")
			fmt.Fprintln(tw, "----\t---------\t---------\t---")
			for _, m := range modes {
				avail := "yes"
				fix := ""
				if !m.Available {
					avail = "no (" + m.Reason + ")"
					fix = m.Fix
				}
				fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", m.Name, avail, m.UseWhen, fix)
			}
			if err := tw.Flush(); err != nil {
				return err
			}
			fmt.Fprintln(c.OutOrStdout())
			fmt.Fprintln(c.OutOrStdout(), "For per-provider mode availability: keylatch doctor <provider>")

			if anyUnavailable {
				return fmt.Errorf("one or more runtime modes are unavailable")
			}
			return nil
		},
	}
	cmd.Flags().BoolVar(&jsonOut, "json", false, "output as JSON")
	return cmd
}

// gatewayLiveness returns the gateway PID and whether it's running.
// Wraps gateway.IsRunning for use in modes_cmd.
func gatewayLiveness(pidPath string) (int, bool) {
	return gateway.IsRunning(pidPath)
}
