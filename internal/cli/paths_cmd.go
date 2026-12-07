package cli

import (
	"fmt"
	"text/tabwriter"

	"github.com/keylatch/keylatch/internal/harness"
	"github.com/keylatch/keylatch/internal/llmcontext"
	"github.com/keylatch/keylatch/internal/paths"
	"github.com/spf13/cobra"
)

// newPathsCmd returns the `keylatch doctor --paths` command.
// Shows all well-known keylatch filesystem paths.
func newPathsCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "paths",
		Short: "Show well-known keylatch filesystem paths",
		RunE: func(c *cobra.Command, _ []string) error {
			env := llmcontext.DefaultLookup
			w := tabwriter.NewWriter(c.OutOrStdout(), 0, 0, 2, ' ', 0)
			fmt.Fprintf(w, "config\t%s\n", paths.Config(env))
			fmt.Fprintf(w, "vault\t%s\n", paths.Vault(env))
			fmt.Fprintf(w, "audit log\t%s\n", paths.Audit(env))
			fmt.Fprintf(w, "gateway pid\t%s\n", paths.GatewayPID(env))
			fmt.Fprintf(w, "gateway log\t%s\n", paths.GatewayLog(env))
			return w.Flush()
		},
	}
}

// envEntry describes a known environment variable and its documentation.
type envEntry struct {
	Name        string
	Description string
}

// knownEnvVars is the ordered list of keylatch-relevant environment
// variables; the agent session signals come from internal/harness.
var knownEnvVars = append([]envEntry{
	{"KEYLATCH_BACKEND", "storage backend when config.json sets none (see keylatch setup vault)"},
	{"KEYLATCH_ALLOW_UNSUPPORTED_BACKEND", "comma-separated backends to open although the support manifest does not enable them"},
	{"KEYLATCH_CONFIG_DIR", "override default config directory (~/.keylatch)"},
	{"KEYLATCH_VAULT_PATH", "overrides vault directory"},
	{"KEYLATCH_AUDIT_PATH", "overrides audit log path"},
	{"KEYLATCH_AUDIT_SALT_PATH", "overrides audit salt path"},
	{"KEYLATCH_TEAM_DIR", "override team data directory"},
	{"KEYLATCH_OP_VAULT", "1Password vault name"},
	{"KEYLATCH_OP_BIN", "path to 1Password CLI binary"},
	{"BW_SESSION", "Bitwarden session token"},
}, agentSignalEnvVars()...)

func agentSignalEnvVars() []envEntry {
	var out []envEntry
	for _, sig := range harness.Signals() {
		desc := sig.Note + " — agent session signal"
		if d, ok := harness.Lookup(sig.Harness); ok {
			desc = d.Name + ": " + desc
		}
		out = append(out, envEntry{Name: sig.Name, Description: desc})
	}
	return out
}

// newEnvCmd returns the `keylatch doctor --env` command.
// Documents recognized environment variables with current values if set.
func newEnvCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "env",
		Short: "Show recognized environment variables and their current values",
		RunE: func(c *cobra.Command, _ []string) error {
			env := llmcontext.DefaultLookup
			w := tabwriter.NewWriter(c.OutOrStdout(), 0, 0, 2, ' ', 0)
			for _, e := range knownEnvVars {
				current := env(e.Name)
				if current != "" {
					fmt.Fprintf(w, "%s\t%s [current: %s]\n", e.Name, e.Description, current)
				} else {
					fmt.Fprintf(w, "%s\t%s\n", e.Name, e.Description)
				}
			}
			return w.Flush()
		},
	}
}
