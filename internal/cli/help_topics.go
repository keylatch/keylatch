// Package cli implements the keylatch command-line interface.
// help_topics.go implements `help`: command help and the reference topics.
// Each topic prints a concise inline reference and a link to the full docs.
package cli

import (
	"fmt"
	"text/tabwriter"

	"github.com/keylatch/keylatch/internal/registry"
	"github.com/keylatch/keylatch/internal/registry/liveproven"
	"github.com/spf13/cobra"
)

// helpTopics are the topics `help <topic>` prints, in listing order.
var helpTopics = []struct {
	name, summary string
	build         func() *cobra.Command
}{
	{"modes", "The five runtime modes", newHelpTopicModesCmd},
	{"security", "The security model in six lines", newHelpTopicSecurityCmd},
	{"backends", "Backend capabilities matrix", newHelpTopicBackendsCmd},
	{"providers", "Registered providers with category, preferred mode and live-proven status", newHelpTopicProvidersCmd},
	{"troubleshooting", "Top issues, the KL- error codes and keylatch doctor", newHelpTopicTroubleshootingCmd},
}

// newHelpCmd returns `help`, which also resolves reference topics. Cobra's own
// help command only finds commands, and cobra's help-topic commands would each
// add a command to the tree.
func newHelpCmd() *cobra.Command {
	long := "Print help for a command, or an inline reference for a topic.\n\nTopics:\n\n"
	for _, t := range helpTopics {
		long += fmt.Sprintf("  %-16s %s\n", t.name, t.summary)
	}
	return &cobra.Command{
		Use:   "help [command|topic]",
		Short: "Help for a command, or a reference topic",
		Long:  long,
		Example: `  keylatch help run
  keylatch help policy allow
  keylatch help modes`,
		RunE: func(c *cobra.Command, args []string) error {
			if len(args) == 1 {
				for _, t := range helpTopics {
					if t.name == args[0] {
						return delegate(c, t.build(), nil)
					}
				}
			}
			if len(args) == 0 {
				return c.Root().Help()
			}
			target, _, err := c.Root().Find(args)
			if target == nil || err != nil {
				return NewUsageError("unknown help topic or command %q: run 'keylatch help' to list them", args[0])
			}
			return target.Help()
		},
	}
}

// newHelpTopicModesCmd prints the five-mode runtime table.
func newHelpTopicModesCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "modes",
		Short: "Five-mode runtime architecture reference",
		RunE: func(c *cobra.Command, _ []string) error {
			w := tabwriter.NewWriter(c.OutOrStdout(), 0, 0, 2, ' ', 0)
			fmt.Fprintln(w, "Runtime modes (keylatch run --runtime <mode>)")
			fmt.Fprintln(w)
			fmt.Fprintln(w, "Mode\tGateway required\tLLM session\tDescription")
			fmt.Fprintln(w, "----\t----------------\t-----------\t-----------")
			fmt.Fprintln(w, "gateway\tYes\tAllowed\tSession token for the gateway; SDKs reach it through their base URL variable (default for API-key HTTP services)")
			fmt.Fprintln(w, "placeholder\tNo (keylatchd)\tAllowed\tPlaceholders keylatchd swaps for the real value toward the connection's own hosts (git, gh, npm, pip, cargo, docker)")
			fmt.Fprintln(w, "adapter\tNo (keylatchd)\tAllowed\tProtocol adapters and credential helpers (Postgres, MySQL, Redis, git credential, ssh-agent)")
			fmt.Fprintln(w, "minted\tNo (keylatchd)\tPolicy\tNot served: --runtime minted is refused. Minted credentials (GitHub App, GCP, Azure, OAuth refresh) are served through placeholder sessions")
			fmt.Fprintln(w, "contained\tNo (keylatchd)\tPolicy and approval\tA Keylatch sandbox holding placeholders; only with --runtime contained")
			_ = w.Flush()
			fmt.Fprintln(c.OutOrStdout())
			fmt.Fprintln(c.OutOrStdout(), "Trust hierarchy (highest to lowest):")
			fmt.Fprintln(c.OutOrStdout(), "  gateway > placeholder > adapter > contained")
			fmt.Fprintln(c.OutOrStdout())
			fmt.Fprintln(c.OutOrStdout(), "Full explainer: docs/architecture/modes.md")
			fmt.Fprintln(c.OutOrStdout(), "Diagnose a provider: keylatch doctor <provider>")
			return nil
		},
	}
}

// newHelpTopicBackendsCmd prints the backend capabilities matrix.
func newHelpTopicBackendsCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "backends",
		Short: "Backend capabilities matrix",
		RunE: func(c *cobra.Command, _ []string) error {
			w := tabwriter.NewWriter(c.OutOrStdout(), 0, 0, 2, ' ', 0)
			fmt.Fprintln(w, "Credential store backends")
			fmt.Fprintln(w)
			fmt.Fprintln(w, "Backend\tKey\tPlatform\tEncrypted\tBiometric\tTeam sharing\tOffline")
			fmt.Fprintln(w, "-------\t---\t--------\t---------\t---------\t------------\t-------")
			fmt.Fprintln(w, "Encrypted file\tfile\tAll\tYes (XChaCha20)\tNo\tNo\tYes")
			fmt.Fprintln(w, "macOS Keychain\tkeychain\tmacOS\tYes (system)\tYes (Touch ID)\tNo\tYes")
			fmt.Fprintln(w, "1Password\top\tAll\tYes\tYes\tYes\tNo")
			fmt.Fprintln(w, "Bitwarden\tbw\tAll\tYes\tNo\tYes\tPartial")
			fmt.Fprintln(w, "HashiCorp Vault\tvault\tAll\tYes\tNo\tYes\tNo")
			fmt.Fprintln(w, "AWS Secrets Manager\taws-sm\tAll\tYes (cloud)\tNo\tYes\tNo")
			fmt.Fprintln(w, "1Password Connect\top-connect\tAll\tYes\tNo\tYes\tNo")
			fmt.Fprintln(w, "GCP Secret Manager\tgcp-sm\tAll\tYes (cloud)\tNo\tYes\tNo")
			fmt.Fprintln(w, "Azure Key Vault\tazure-kv\tAll\tYes (cloud)\tNo\tYes\tNo")
			fmt.Fprintln(w, "Doppler\tdoppler\tAll\tYes (cloud)\tNo\tYes\tNo")
			fmt.Fprintln(w, "Infisical\tinfisical\tAll\tYes (cloud)\tNo\tYes\tNo")
			fmt.Fprintln(w, "Bitwarden Secrets Manager\tbws\tAll\tYes (cloud)\tNo\tYes\tNo")
			fmt.Fprintln(w, "SOPS (age)\tsops\tAll\tYes (file)\tNo\tYes\tYes")
			_ = w.Flush()
			fmt.Fprintln(c.OutOrStdout())
			fmt.Fprintln(c.OutOrStdout(), "Set backend: keylatch config set backend <key>")
			fmt.Fprintln(c.OutOrStdout(), "Full reference: docs/backends/index.md")
			return nil
		},
	}
}

// newHelpTopicProvidersCmd prints all registered providers with category and preferred mode.
func newHelpTopicProvidersCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "providers",
		Short: "List registered providers with category, preferred runtime mode and live-proven status",
		RunE: func(c *cobra.Command, _ []string) error {
			templates := registry.List()
			if len(templates) == 0 {
				fmt.Fprintln(c.OutOrStdout(), "No providers registered. Run 'keylatch setup' first.")
				return nil
			}

			w := tabwriter.NewWriter(c.OutOrStdout(), 0, 0, 2, ' ', 0)
			fmt.Fprintln(w, "Provider\tDisplay Name\tCategory\tPreferred mode\tTrust\tStatus")
			fmt.Fprintln(w, "--------\t------------\t--------\t--------------\t-----\t------")
			for _, t := range templates {
				fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%d\t%s\n",
					t.Provider,
					t.DisplayName,
					t.Category,
					t.RuntimeSupport.Preferred,
					t.TrustLevel,
					liveproven.Status(t.Provider),
				)
			}
			_ = w.Flush()
			fmt.Fprintln(c.OutOrStdout())
			fmt.Fprintln(c.OutOrStdout(), "Status: live-proven providers are exercised nightly against the real service; every other template is community.")
			fmt.Fprintln(c.OutOrStdout(), "Connect: keylatch connection add <provider> <field> <value>")
			fmt.Fprintln(c.OutOrStdout(), "Full catalog: docs/providers/index.md")
			return nil
		},
	}
}

// newHelpTopicSecurityCmd prints a six-line security model summary.
func newHelpTopicSecurityCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "security",
		Short: "Security model summary",
		RunE: func(c *cobra.Command, _ []string) error {
			fmt.Fprintln(c.OutOrStdout(), "Keylatch security model")
			fmt.Fprintln(c.OutOrStdout())
			fmt.Fprintln(c.OutOrStdout(), "1. LLM session detection — restricts the UI to")
			fmt.Fprintln(c.OutOrStdout(), "   status-only scope when an LLM session signal is set (CLAUDECODE,")
			fmt.Fprintln(c.OutOrStdout(), "   CODEX_SANDBOX, CURSOR_AGENT, GEMINI_CLI, OPENCODE, ...; see 'keylatch doctor --env').")
			fmt.Fprintln(c.OutOrStdout(), "   These signals can be unset or forged by the process itself: a convenience")
			fmt.Fprintln(c.OutOrStdout(), "   label, not a security boundary.")
			fmt.Fprintln(c.OutOrStdout(), "2. Runtime mode guard — enforces a 30-cell policy matrix (IsLLMSession x")
			fmt.Fprintln(c.OutOrStdout(), "   RuntimeMode x ApprovalJWT). The contained runtime needs policy and approval in")
			fmt.Fprintln(c.OutOrStdout(), "   LLM sessions; the modes that hand a token or a placeholder are always allowed.")
			fmt.Fprintln(c.OutOrStdout(), "3. Gateway isolation — agent processes receive only a short-lived session token")
			fmt.Fprintln(c.OutOrStdout(), "   and a gateway URL. Provider keys never return to the agent process.")
			fmt.Fprintln(c.OutOrStdout(), "4. Encrypted at rest — all backends encrypt values before write. No plaintext")
			fmt.Fprintln(c.OutOrStdout(), "   on disk.")
			fmt.Fprintln(c.OutOrStdout(), "5. Tamper-evident audit log — HMAC-chained, value-free, written to")
			fmt.Fprintln(c.OutOrStdout(), "   ~/.keylatch/audit.log (mode 0600).")
			fmt.Fprintln(c.OutOrStdout(), "6. Canary leak detection — sentinel values injected at test time; CI static")
			fmt.Fprintln(c.OutOrStdout(), "   grep catches any canary escaping into production code.")
			fmt.Fprintln(c.OutOrStdout())
			fmt.Fprintln(c.OutOrStdout(), "Full model: docs/security.md")
			fmt.Fprintln(c.OutOrStdout(), "Vulnerability disclosure: SECURITY.md")
			return nil
		},
	}
}

// newHelpTopicTroubleshootingCmd prints the top 10 user issues and KL-error-code index.
func newHelpTopicTroubleshootingCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "troubleshooting",
		Short: "Top issues, error-code index, and keylatch doctor",
		RunE: func(c *cobra.Command, _ []string) error {
			out := c.OutOrStdout()
			fmt.Fprintln(out, "Keylatch — top troubleshooting issues")
			fmt.Fprintln(out)
			fmt.Fprintln(out, "1.  Daemon not running")
			fmt.Fprintln(out, "      Symptom: 'connection refused' or 'keylatch run' hangs.")
			fmt.Fprintln(out, "      Fix:     run 'keylatch gateway up' then retry.")
			fmt.Fprintln(out)
			fmt.Fprintln(out, "2.  Backend unavailable (KL-0100–0199)")
			fmt.Fprintln(out, "      Symptom: exit 4 (BackendUnavailable).")
			fmt.Fprintln(out, "      Fix:     run 'keylatch doctor' — check backend row.")
			fmt.Fprintln(out, "               macOS: unlock Keychain with Touch ID first.")
			fmt.Fprintln(out)
			fmt.Fprintln(out, "3.  LLM session block (KL-0500–0599)")
			fmt.Fprintln(out, "      Symptom: exit 2 (SecurityBlock); 'blocked in LLM session'.")
			fmt.Fprintln(out, "      Fix:     use 'keylatch run' so the credential never reaches the agent.")
			fmt.Fprintln(out, "               For the contained runtime: policy and an approval are required.")
			fmt.Fprintln(out)
			fmt.Fprintln(out, "4.  ApprovalJWT missing or invalid")
			fmt.Fprintln(out, "      Symptom: exit 2; 'ApprovalJWT required for the contained runtime'.")
			fmt.Fprintln(out, "      Fix:     approve the request in 'keylatch ui' (approval inbox),")
			fmt.Fprintln(out, "               then re-run with the JWT printed by the approval step.")
			fmt.Fprintln(out)
			fmt.Fprintln(out, "5.  Gateway port conflict")
			fmt.Fprintln(out, "      Symptom: 'bind: address already in use' on port 7890 or 7878.")
			fmt.Fprintln(out, "      Fix:     set KEYLATCH_GATEWAY_ADDR=127.0.0.1:<free-port> in env.")
			fmt.Fprintln(out)
			fmt.Fprintln(out, "6.  Bootstrap fails (KL-0001–0099)")
			fmt.Fprintln(out, "      Symptom: 'bootstrap: ...' error on first run.")
			fmt.Fprintln(out, "      Fix:     run 'keylatch doctor' to diagnose,")
			fmt.Fprintln(out, "               then 'keylatch setup' to repair.")
			fmt.Fprintln(out)
			fmt.Fprintln(out, "7.  No providers registered (KL-0200–0299)")
			fmt.Fprintln(out, "      Symptom: 'no providers registered'; empty 'keylatch connection list'.")
			fmt.Fprintln(out, "      Fix:     run 'keylatch setup' to load default templates.")
			fmt.Fprintln(out)
			fmt.Fprintln(out, "8.  Audit log missing or unwritable (KL-0600–0699)")
			fmt.Fprintln(out, "      Symptom: 'audit: write failure'; log not at ~/.keylatch/audit.log.")
			fmt.Fprintln(out, "      Fix:     check permissions: chmod 0600 ~/.keylatch/audit.log")
			fmt.Fprintln(out, "               or set KEYLATCH_AUDIT_PATH to a writable path.")
			fmt.Fprintln(out)
			fmt.Fprintln(out, "9.  Wizard not completing")
			fmt.Fprintln(out, "      Symptom: 'keylatch ui' shows wizard loop; readiness check fails.")
			fmt.Fprintln(out, "      Fix:     open 127.0.0.1:7890 in a browser and complete each step.")
			fmt.Fprintln(out, "               Set wizard.completed: true in keylatch.yaml to skip.")
			fmt.Fprintln(out)
			fmt.Fprintln(out, "10. Spectral lint failure (OpenAPI spec)")
			fmt.Fprintln(out, "      Symptom: CI openapi-lint job fails.")
			fmt.Fprintln(out, "      Fix:     run 'npx @stoplight/spectral-cli lint docs/api/openapi.yaml'")
			fmt.Fprintln(out, "               locally. Fix the reported rule violations.")
			fmt.Fprintln(out)

			w := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
			fmt.Fprintln(w, "KL-XXXX error code ranges")
			fmt.Fprintln(w)
			fmt.Fprintln(w, "Range\tArea\tExamples")
			fmt.Fprintln(w, "-----\t----\t--------")
			fmt.Fprintln(w, "KL-0001–0099\tCore / config\tBootstrap failures, config parse errors")
			fmt.Fprintln(w, "KL-0100–0199\tBackend\tBackend unavailable, encrypt/decrypt errors")
			fmt.Fprintln(w, "KL-0200–0299\tRegistry\tProvider not found, schema validation failures")
			fmt.Fprintln(w, "KL-0300–0399\tRuntime / runner\tMode unavailable, command not in allowlist")
			fmt.Fprintln(w, "KL-0400–0499\tGateway\tGateway not running, token expired, SSRF blocked")
			fmt.Fprintln(w, "KL-0500–0599\tSecurity\tLLM session block, ApprovalJWT missing/invalid")
			fmt.Fprintln(w, "KL-0600–0699\tAudit\tAudit log write failure, chain verification error")
			_ = w.Flush()

			fmt.Fprintln(out)
			fmt.Fprintln(out, "Full troubleshooting guide: docs/troubleshooting.md")
			fmt.Fprintln(out, "Run diagnostics:            keylatch doctor")
			return nil
		},
	}
}
