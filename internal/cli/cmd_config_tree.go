package cli

import (
	"fmt"
	"os"

	"github.com/keylatch/keylatch/internal/exitcode"
	"github.com/keylatch/keylatch/internal/llmcontext"
	"github.com/spf13/cobra"
)

// newConfigTreeCmd returns `config`: settings, backup and the keys that protect them.
func newConfigTreeCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "config",
		Short: "Read and change settings, back up and restore, rotate keys",
		Long: `Manage the Keylatch configuration file (~/.keylatch/config.json), which holds
no secret, back up and restore Keylatch's own configuration, and rotate the keys
that protect the vault. Credentials are added with 'keylatch connection add'.`,
		Example: `  keylatch config get
  keylatch config set backend keychain
  keylatch config backup --output keylatch-backup.tar`,
	}
	cmd.AddCommand(newConfigGetTreeCmd(), newConfigSetCmd(), newBackupCmd(), newRestoreCmd(), newConfigKeysCmd())
	return cmd
}

func newConfigGetTreeCmd() *cobra.Command {
	get, list := newConfigGetCmd(), newConfigListCmd()
	cmd := &cobra.Command{
		Use:   "get [<key>]",
		Short: "Print one setting, or all of them when no key is given",
		Long: `Print the value of one configuration key, or every setting when no key is
given. Only non-secret values are stored in the configuration.`,
		Example: `  keylatch config get backend
  keylatch config get --json`,
		Args: cobra.MaximumNArgs(1),
	}
	allFlagsFrom(cmd, list)
	cmd.RunE = func(c *cobra.Command, args []string) error {
		if len(args) == 0 {
			return delegate(c, list, nil)
		}
		return delegate(c, get, args)
	}
	return cmd
}

func newConfigKeysCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "keys",
		Short: "Rotate the keys that protect the vault",
		Long:  `Rotate the keys that protect the vault. The status of the keys shows in 'keylatch doctor'.`,
		Example: `  keylatch config keys rotate
  keylatch config keys rotate --to passphrase`,
	}
	cmd.AddCommand(newConfigKeysRotateCmd())
	return cmd
}

func newConfigKeysRotateCmd() *cobra.Command {
	rewrap, term, trust, broker := newKeysRewrapCmd(), newKeyringRotateTermCmd(), newBackendUpgradeTrustCmd(), newBrokerRotateKeysCmd()
	cmd := &cobra.Command{
		Use:   "rotate",
		Short: "Rotate the vault key, the keyring term or the broker master key",
		Long: `Rotate the keys. With the system broker installed this replaces the broker
master key and rewraps every key it holds. Otherwise it starts a new data key
term in the keyring and brings the keyring to the current root-of-trust schema.
With --to keystore or --to passphrase it moves the vault key under the OS
keyring or a passphrase typed on the terminal instead, generating a fresh key;
with --to xchacha20-poly1305 or --to aes-256-gcm it re-encrypts every stored value under that cipher.
Needs a human at a terminal.`,
		Example: `  keylatch config keys rotate
  keylatch config keys rotate --to keystore`,
		Args: cobra.NoArgs,
	}
	flagsFrom(cmd, rewrap, "to")
	cmd.Flag("to").Usage = "move the vault key to keystore or passphrase, or re-encrypt under xchacha20-poly1305 or aes-256-gcm"
	cmd.RunE = func(c *cobra.Command, _ []string) error {
		if llmcontext.IsLLMSession(llmcontext.DefaultLookup) {
			fmt.Fprintln(c.ErrOrStderr(), "[keylatch] Blocked: config keys rotate is not permitted in LLM sessions: it replaces the keys that protect the vault")
			os.Exit(exitcode.SecurityBlock)
			return nil
		}
		to, _ := c.Flags().GetString("to")
		switch {
		case to == bootstrapKEKKeystore || to == bootstrapKEKPassphrase:
			return delegate(c, rewrap, nil)
		case to != "":
			return runMigrateCipher(c, to)
		case brokerInstalled(llmcontext.DefaultLookup):
			return delegate(c, broker, nil)
		}
		if err := delegate(c, term, nil); err != nil {
			return err
		}
		return delegate(c, trust, nil)
	}
	return cmd
}
