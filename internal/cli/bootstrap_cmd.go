package cli

import (
	"bufio"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/keylatch/keylatch/internal/bootstrap"
	"github.com/keylatch/keylatch/internal/llmcontext"
	"github.com/spf13/cobra"
)

// newBootstrapCmd returns the `bootstrap` subcommand.
// NOT guarded by GuardLLMSession — bootstrap is value-free.
func newBootstrapCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "bootstrap",
		Short: "Initialize the keylatch configuration directory",
		Long: `Bootstrap creates ~/.keylatch/ (0700), ~/.keylatch/vault/ (0700),
~/.keylatch/audit.log (0600), ~/.keylatch/config.json (0600) and a
default-deny policy (kept if one exists) with safe defaults. Running bootstrap a second time is a no-op unless --force
is passed, which destroys and re-creates the cryptographic keyring after
an interactive confirmation prompt. KEYLATCH_PASSPHRASE has no effect.

With an unsupported backend opted into (KEYLATCH_ALLOW_UNSUPPORTED_BACKEND), such as
file, the vault identity, from which the key-encryption key
is derived, is stored in the OS keyring (macOS Keychain, Windows DPAPI or a
freedesktop Secret Service). Without a usable keyring, bootstrap run from a
terminal asks for a passphrase that wraps the key instead (--kek passphrase
asks for it even when a keyring exists). With neither a keyring nor a
terminal it fails: no flag and no environment variable can make it keep the
key in a plaintext file; only allow_insecure_file_kek in the operator's own
config file can. Re-running bootstrap moves a plaintext identity from an
older install into the keyring.`,
		RunE: func(c *cobra.Command, _ []string) error {
			dryRun, _ := c.Flags().GetBool("dry-run")
			jsonOut, _ := c.Flags().GetBool("json")
			backend, _ := c.Flags().GetString("backend")
			force, _ := c.Flags().GetBool("force")
			kekMode, _ := c.Flags().GetString("kek")

			// --force requires explicit user confirmation before proceeding.
			if force && !dryRun {
				fmt.Fprint(c.OutOrStdout(), "Destroy existing keyring and re-initialize? [y/N]: ")
				scanner := bufio.NewScanner(c.InOrStdin())
				scanner.Scan()
				if err := scanner.Err(); err != nil {
					return fmt.Errorf("--force: read confirmation: %w", err)
				}
				answer := strings.TrimSpace(scanner.Text())
				if !strings.EqualFold(answer, "y") && !strings.EqualFold(answer, "yes") {
					fmt.Fprintln(c.OutOrStdout(), "Aborted.")
					return nil
				}
			}

			plan, err := bootstrap.Run(c.Context(), bootstrap.Options{
				DryRun:          dryRun,
				JSON:            jsonOut,
				Backend:         backend,
				Env:             llmcontext.DefaultLookup,
				Force:           force,
				Confirm:         true, // CLI handles confirmation above
				InsecureFileKEK: insecureFileKEKAllowed(),
				KEKMode:         kekMode,
				Passphrase:      vaultPassphraseOption(),
			})
			if err != nil {
				fmt.Fprintf(c.ErrOrStderr(), "bootstrap: %v\n", err)
				return reported(1, err)
			}

			if !dryRun {
				if _, polErr := ensureDefaultPolicy(); polErr != nil {
					fmt.Fprintf(c.ErrOrStderr(), "bootstrap: default-deny policy: %v\n", polErr)
					return reported(1, polErr)
				}
			}

			if jsonOut {
				b, marshalErr := bootstrap.RenderJSON(plan)
				if marshalErr != nil {
					fmt.Fprintf(c.ErrOrStderr(), "bootstrap: marshal: %v\n", marshalErr)
					return reported(1, marshalErr)
				}
				fmt.Fprintln(c.OutOrStdout(), string(b))
			} else {
				fmt.Fprint(c.OutOrStdout(), bootstrap.RenderText(plan))
			}
			return nil
		},
	}

	cmd.Flags().Bool("dry-run", false, "plan steps without writing any files")
	cmd.Flags().Bool("json", false, "output plan as JSON")
	cmd.Flags().String("backend", "", "backend to set up (required): op, bw, keychain, file or another backend id")
	cmd.Flags().Bool("force", false, "destroy existing keyring and re-initialize (prompts for confirmation)")
	cmd.Flags().String("kek", "", "how the vault key is held: keystore or passphrase (default: keystore, then passphrase when no keyring is usable)")

	return cmd
}

// bootstrapPlanJSON is the JSON shape returned for --json output. Exported for
// use in e2e tests.
//
//nolint:unused // used by ParseBootstrapPlan below and in integration tests
type bootstrapPlanJSON struct {
	Steps    []bootstrap.PlanStep `json:"Steps"`
	Warnings []string             `json:"Warnings"`
}

// ParseBootstrapPlan parses bootstrap --json output for use in tests.
func ParseBootstrapPlan(data []byte) (bootstrap.Plan, error) {
	var p bootstrap.Plan
	if err := json.Unmarshal(data, &p); err != nil {
		return bootstrap.Plan{}, err
	}
	return p, nil
}
