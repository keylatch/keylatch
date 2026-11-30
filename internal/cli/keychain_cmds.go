package cli

import (
	"errors"
	"fmt"

	"github.com/keylatch/keylatch/internal/backend"
	"github.com/keylatch/keylatch/internal/backend/dispatch"
	"github.com/keylatch/keylatch/internal/backend/keychain"
	"github.com/keylatch/keylatch/internal/config"
	"github.com/keylatch/keylatch/internal/exitcode"
	"github.com/keylatch/keylatch/internal/llmcontext"
	"github.com/keylatch/keylatch/internal/paths"
	"github.com/spf13/cobra"
)

// newKeychainInitCmd returns the `keychain-init [service]` command.
func newKeychainInitCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "keychain-init [service]",
		Short: "Initialize or verify the dedicated Keylatch keychain",
		Long: `keychain-init creates the dedicated locked keychain (~/.keylatch/keylatch.keychain-db)
and stores the unlock credential in the login keychain under a binary-path ACL.

Safe to re-run: an existing, working unlock credential is reused rather than
regenerated. Use --force only if you have confirmed you accept losing access
to secrets stored under the current credential (e.g. the login-keychain
unlock item was lost or corrupted).

Use --verify-acl to re-validate the ACL after a binary path change.`,
	}
	cmd.Flags().Bool("verify-acl", false, "verify the keychain ACL instead of initializing")
	cmd.Flags().Bool("force", false, "re-initialize the unlock credential, destroying access to existing secrets (DATA LOSS)")

	cmd.RunE = func(c *cobra.Command, args []string) error {
		ctx := c.Context()
		verifyACL, _ := c.Flags().GetBool("verify-acl")
		force, _ := c.Flags().GetBool("force")

		cfg := loadCLIConfig(c)
		env := llmcontext.DefaultLookup

		// Force keychain backend for this command.
		cfg.Backend = "keychain"
		dispatch.ClearCached()

		b, err := dispatch.Select(ctx, cfg, env)
		if err != nil {
			if errors.Is(err, backend.ErrUnavailable) {
				fmt.Fprintf(c.ErrOrStderr(), "Error: keychain backend unavailable: %v\n", err)
				return reported(exitcode.BackendUnavailable, nil)
			}
			fmt.Fprintf(c.ErrOrStderr(), "Error: %v\n", err)
			return reported(exitcode.UserError, err)
		}

		kb, ok := b.(*keychain.KeychainBackend)
		if !ok {
			fmt.Fprintf(c.ErrOrStderr(), "Error: backend is not a KeychainBackend\n")
			return reported(exitcode.UserError, nil)
		}

		if verifyACL {
			if err := kb.VerifyACL(ctx); err != nil {
				if errors.Is(err, backend.ErrACLMismatch) {
					fmt.Fprintf(c.ErrOrStderr(),
						"ACL mismatch: keylatch binary path differs from stored ACL entry. "+
							"Run: keylatch doctor --fix\n")
					return reported(exitcode.BackendUnavailable, nil)
				}
				fmt.Fprintf(c.ErrOrStderr(), "Error: %v\n", err)
				return reported(exitcode.UserError, err)
			}
			fmt.Fprintln(c.OutOrStdout(), "ACL OK")
			return nil
		}

		service := "default"
		if len(args) > 0 {
			service = args[0]
		}

		var initErr error
		if force {
			initErr = kb.ForceReinit(ctx, service)
		} else {
			initErr = kb.Init(ctx, service)
		}
		if initErr != nil {
			fmt.Fprintf(c.ErrOrStderr(), "Error: keychain-init: %v\n", initErr)
			return reported(exitcode.UserError, initErr)
		}

		fmt.Fprintf(c.OutOrStdout(), "Keychain initialized for service: %s\n", service)
		return nil
	}

	return cmd
}

// loadCLIConfig loads the config file. Returns the default config on error.
func loadCLIConfig(c *cobra.Command) config.Config {
	cfg, err := config.Load(paths.Config(llmcontext.DefaultLookup))
	if err != nil {
		return config.Default()
	}
	return cfg
}
