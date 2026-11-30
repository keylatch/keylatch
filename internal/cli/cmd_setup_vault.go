package cli

import (
	"fmt"
	"os"
	"slices"
	"strings"

	"github.com/keylatch/keylatch/internal/config"
	"github.com/spf13/cobra"
)

// newSetupVaultCmd chooses, signs in to or switches the vault that holds the
// credentials, and moves items between vaults.
func newSetupVaultCmd() *cobra.Command {
	var (
		unlock  = newBWUnlockCmd()
		bwInit  = newBWInitCmd()
		signin  = newOPSigninCmd()
		opInit  = newOPInitCmd()
		keychn  = newKeychainInitCmd()
		login   = newBackendLoginCmd()
		boot    = newBootstrapCmd()
		imp     = newMigrateImportCmd()
		inv     = newMigrateInventoryCmd()
		listing = newBackendListCmd()
	)
	cmd := &cobra.Command{
		Use:   "vault [<vault>] [<service>]",
		Short: "Choose, sign in to or switch the credential vault",
		Long: `Choose the vault Keylatch keeps credentials in, sign in to it, and move items
between vaults.

  setup vault                       list the vaults and their support tier
  setup vault keychain              create or verify the dedicated macOS keychain
                                    (--verify-acl re-checks it after a binary change)
  setup vault bitwarden             unlock Bitwarden or Vaultwarden (--ttl sets how long)
  setup vault bitwarden <service>   store a service credential in Bitwarden
                                    (--field names the item field, --from-stdin reads it)
  setup vault 1password [<service>] check 1Password sign-in, or store a credential
                                    (op --ref NAME stores the 1Password
                                    service-account credential like a remote vault)
  setup vault <vault>               log in to a remote vault (` + strings.Join(config.RemoteBackendIDs, ", ") + `);
                                    --ref names where the credential is kept
  setup vault file                  create the configuration directory and keyring
                                    (--kek chooses how the key is kept, --force re-creates it)

--to bw|op|broker moves the items of --map's inventory into that vault: it makes
the plan unless --plan names one, then imports it; --dry-run compares and writes
nothing, --manifest-out records a keyed hash per item and --passphrase-stdin
reads the recovery passphrase.`,
		Example: `  keylatch setup vault
  keylatch setup vault bitwarden
  keylatch setup vault vault --ref vault-prod
  keylatch setup vault --to broker --map map.yaml --dry-run`,
		Args: cobra.MaximumNArgs(2),
	}
	flagsFrom(cmd, bwInit, "field", "from-stdin")
	flagsFrom(cmd, unlock, "ttl")
	flagsFrom(cmd, login, "ref")
	flagsFrom(cmd, keychn, "verify-acl")
	flagsFrom(cmd, boot, "kek", "force", "dry-run", "json")
	flagsFrom(cmd, imp, "to", "map", "plan", "passphrase-stdin", "manifest-out")
	cmd.RunE = func(c *cobra.Command, args []string) error {
		if c.Flags().Changed("to") {
			if !c.Flags().Changed("map") {
				return NewUsageError("setup vault --to needs --map (the inventory map the plan comes from)")
			}
			if !c.Flags().Changed("plan") {
				return migrateWithPlan(c, inv, imp)
			}
			return delegate(c, imp, nil)
		}
		if len(args) == 0 {
			return delegate(c, listing, nil)
		}
		id, rest := strings.ToLower(args[0]), args[1:]
		switch {
		case id == "bitwarden" || id == "bw":
			if len(rest) > 0 {
				return delegate(c, bwInit, rest)
			}
			return delegate(c, unlock, nil)
		case id == "op" && c.Flags().Changed("ref"):
			return delegate(c, login, []string{id})
		case id == "1password" || id == "op":
			if len(rest) > 0 {
				return delegate(c, opInit, rest)
			}
			return delegate(c, signin, nil)
		case id == "keychain":
			return delegate(c, keychn, nil)
		case slices.Contains(config.RemoteBackendIDs, config.BackendID(id)):
			return delegate(c, login, []string{id})
		}
		if len(rest) > 0 {
			return NewUsageError("setup vault %s takes no service name", id)
		}
		if err := boot.Flags().Set("backend", id); err != nil {
			return err
		}
		return delegate(c, boot, nil)
	}
	return cmd
}

// migrateWithPlan makes the inventory plan for --map, then imports it.
func migrateWithPlan(c *cobra.Command, inv, imp *cobra.Command) error {
	tmp, err := os.CreateTemp("", "keylatch-plan-*.json")
	if err != nil {
		return NewInternalError("create the plan file: %v", err)
	}
	name := tmp.Name()
	_ = tmp.Close()
	defer func() { _ = os.Remove(name) }()
	if err := inv.Flags().Set("out", name); err != nil {
		return err
	}
	if err := delegate(c, inv, nil); err != nil {
		return err
	}
	if err := imp.Flags().Set("plan", name); err != nil {
		return err
	}
	fmt.Fprintf(c.ErrOrStderr(), "setup vault: planned the move of the items in %s\n", c.Flag("map").Value.String())
	return delegate(c, imp, nil)
}
