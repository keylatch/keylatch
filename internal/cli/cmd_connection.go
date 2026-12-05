package cli

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/keylatch/keylatch/internal/audit"
	"github.com/keylatch/keylatch/internal/backend"
	"github.com/keylatch/keylatch/internal/backend/dispatch"
	"github.com/keylatch/keylatch/internal/brokerapi"
	"github.com/keylatch/keylatch/internal/config"
	"github.com/keylatch/keylatch/internal/connections"
	"github.com/keylatch/keylatch/internal/customsecret"
	"github.com/keylatch/keylatch/internal/exitcode"
	"github.com/keylatch/keylatch/internal/llmcontext"
	"github.com/keylatch/keylatch/internal/paths"
	"github.com/keylatch/keylatch/internal/registry"
	"github.com/keylatch/keylatch/internal/vault"
	vmeta "github.com/keylatch/keylatch/internal/vault/meta"
	"github.com/spf13/cobra"
)

// newConnectionCmd returns the `connection` group: everything about the
// credentials Keylatch holds for a provider or a custom service.
func newConnectionCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "connection",
		Short: "Add, inspect, test and remove connections",
		Long: `A connection is a stored credential for a provider or a custom service, with
the rules that decide where it may be sent. Commands here never print a value.`,
		Example: `  keylatch connection list
  keylatch connection add openai
  keylatch connection show openai`,
	}
	cmd.AddCommand(newConnectionAddCmd(), newConnectionListCmd(), newConnectionShowCmd(),
		newConnectionTestCmd(), newConnectionRemoveCmd(), newConnectionRollbackCmd())
	return cmd
}

// newConnectionAddCmd connects a provider, a catalog app or a custom service.
func newConnectionAddCmd() *cobra.Command {
	legacy := newConnectCmd()
	legacy.RemoveCommand(legacy.Commands()...)
	secretAdd := newSecretAddCmd()
	cmd := &cobra.Command{
		Use:   "add [provider]",
		Short: "Connect a provider, a catalog app or a custom service",
		Long: `Connect a provider template or an app from the catalog by id.

Without an id on a terminal, an interactive search over the catalog picks one.
With --custom the connection is a custom secret for a service that has no
template: a value (typed at the hidden prompt with --value-stdin, or an op://,
aws-sm:// or hashivault:// reference with --ref), the hosts and paths it may be sent to,
and how it is injected. Without a name, --custom asks for them interactively.
An agent session cannot add a custom secret.

On an existing connection, --local-only FIELD=MODE changes how that field is
delivered; weakening the delivery needs a human.`,
		Example: `  keylatch connection add openai
  printf '%s' "$KEY" | keylatch connection add openai -f api_key=@-
  keylatch connection add acme --custom --value-stdin --host api.acme.example --header "Authorization: Bearer {value}"
  keylatch connection add acme --custom --ref op://Private/acme/key --host api.acme.example --header "Authorization: Bearer {value}"`,
		Args: cobra.MaximumNArgs(1),
	}
	allFlagsFrom(cmd, legacy)
	flagsFrom(cmd, secretAdd, "value-stdin", "base-url-env", "basic", "header", "method", "path", "query", "replace")
	cmd.Flags().Bool("custom", false, "add a custom secret for a service with no provider template")
	cmd.Flags().String("expires-at", "", "RFC3339 time the credential expires (shown by connection list)")
	cmd.RunE = func(c *cobra.Command, args []string) error {
		custom, _ := c.Flags().GetBool("custom")
		expiresAt, _ := c.Flags().GetString("expires-at")
		var expires time.Time
		if expiresAt != "" {
			t, err := time.Parse(time.RFC3339, expiresAt)
			if err != nil {
				return NewUsageError("--expires-at must be RFC3339, for example 2026-08-01T00:00:00Z")
			}
			expires = t
		}
		var expiryPaths []string
		if !expires.IsZero() {
			if len(args) == 0 {
				return NewUsageError("--expires-at needs the connection name: keylatch connection add <connection> --expires-at <time>")
			}
			var perr error
			if expiryPaths, perr = expiryFieldPaths(c, args[0], custom); perr != nil {
				return perr
			}
		}
		var err error
		switch {
		case custom && len(args) == 0:
			err = delegate(c, customConnectInteractive(), args)
		case custom:
			err = delegate(c, secretAdd, args)
		case changedLocalOnlyOnExisting(c, args):
			err = setLocalOnlyOnExisting(c, args[0])
		default:
			err = delegate(c, legacy, args)
		}
		if err == nil && len(expiryPaths) > 0 {
			err = setConnectionExpiry(c, expiryPaths, expires)
		}
		return err
	}
	return cmd
}

// customConnectInteractive is the prompt-driven flow for a custom connection.
func customConnectInteractive() *cobra.Command {
	legacy := newConnectCmd()
	for _, sub := range legacy.Commands() {
		if sub.Name() == "custom" {
			return sub
		}
	}
	panic("internal: no interactive custom flow")
}

// changedLocalOnlyOnExisting reports a request to change the delivery mode of
// a field of a connection that already exists, with no new field values.
func changedLocalOnlyOnExisting(c *cobra.Command, args []string) bool {
	if len(args) != 1 || !c.Flags().Changed("local-only") || c.Flags().Changed("field") || c.Flags().Changed("from-env") ||
		c.Flags().Changed("stdin-field") || c.Flags().Changed("provider-ref") {
		return false
	}
	ns, _ := c.Flags().GetString("namespace")
	store := newDispatchedStore(loadCLIConfig(c), llmcontext.DefaultLookup)
	_, err := connections.Load(c.Context(), ns, args[0], store)
	return err == nil
}

func setLocalOnlyOnExisting(c *cobra.Command, provider string) error {
	modes, _ := c.Flags().GetStringArray("local-only")
	var set *cobra.Command
	for _, sub := range newLocalOnlyCmd().Commands() {
		set = sub
	}
	for _, m := range modes {
		field, mode, ok := strings.Cut(m, "=")
		if !ok {
			return NewUsageError("--local-only takes FIELD=MODE, got %q", m)
		}
		if err := delegate(c, set, []string{provider, field, mode}); err != nil {
			return err
		}
	}
	return nil
}

// expiryFieldPaths names the stored fields an expiry attaches to: the secret
// fields of a provider template, or the value of a custom secret or catalog
// app. It fails for an unknown connection before anything is added.
func expiryFieldPaths(c *cobra.Command, name string, custom bool) ([]string, error) {
	if custom {
		return []string{customsecret.ValuePath(name)}, nil
	}
	tmpl, err := registry.Get(name)
	if err == nil && tmpl.Custom == nil {
		ns, _ := c.Flags().GetString("namespace")
		if ns == "" {
			ns = "default"
		}
		var out []string
		for _, f := range tmpl.SecretFields {
			out = append(out, connections.SecretFieldPath(ns, tmpl.Category, name, f.Name))
		}
		return out, nil
	}
	if entry, ok := catalogEntry(name); ok {
		return []string{customsecret.ValuePath(entry.App)}, nil
	}
	if err == nil {
		return []string{customsecret.ValuePath(name)}, nil
	}
	return nil, NewUsageError("--expires-at: unknown connection %q", displaySafe(name))
}

// setConnectionExpiry records when the stored credential at the given paths expires.
func setConnectionExpiry(c *cobra.Command, fieldPaths []string, at time.Time) error {
	cfg, env := loadCLIConfig(c), llmcontext.DefaultLookup
	if brokerStoreActive(llmcontext.DefaultLookup) {
		return setBrokerExpiry(llmcontext.DefaultLookup, fieldPaths, at)
	}
	// Recording the first version of a value is a vault write, audited like
	// any other.
	l, done, err := requireAuditLogger("connection add --expires-at")
	if err != nil {
		return err
	}
	defer done()
	ctx := audit.WithEmitter(c.Context(), audit.AsEmitter(l))
	n := 0
	for _, p := range fieldPaths {
		m, err := inUserVersionMeta(ctx, p, cfg, env)
		if err != nil {
			return withExitCode(exitcode.OperationFailed, fmt.Errorf("[keylatch] error: record expiry: %w", err))
		}
		if m == nil {
			continue
		}
		m.ExpiresAt = &at
		if err := vault.SetMeta(ctx, p, *m, cfg, env); err != nil {
			return withExitCode(exitcode.OperationFailed, fmt.Errorf("[keylatch] error: record expiry: %w", err))
		}
		n++
	}
	if n == 0 {
		return withExitCode(exitcode.OperationFailed, errors.New("[keylatch] error: --expires-at: the connection stores no field to attach an expiry to"))
	}
	return nil
}

// inUserVersionMeta returns the version metadata of the in-user field at p,
// which is where an expiry lives, or nil when no value is stored there. A
// value connection add stored has no version record yet: the current value is
// recorded as the first version, so the expiry has a record to live in and
// the stored value is unchanged.
func inUserVersionMeta(ctx context.Context, p string, cfg config.Config, lookup llmcontext.Lookup) (*vmeta.Meta, error) {
	m, err := vault.GetMeta(ctx, p, cfg, lookup)
	if err == nil {
		return &m, nil
	}
	if !errors.Is(err, backend.ErrNotFound) {
		return nil, err
	}
	b, err := dispatch.Select(ctx, cfg, lookup)
	if err != nil {
		return nil, err
	}
	value, _, err := b.Get(ctx, p)
	defer clear(value)
	if errors.Is(err, backend.ErrNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if _, err := vault.RotateValue(ctx, p, value, vmeta.Meta{}, cfg, lookup); err != nil {
		return nil, err
	}
	m, err = vault.GetMeta(ctx, p, cfg, lookup)
	if err != nil {
		return nil, err
	}
	return &m, nil
}

// setBrokerExpiry records the expiry in the system broker, which keeps the
// credentials, for each field it holds. Each is approved at the presence
// prompt, which names the date.
func setBrokerExpiry(lookup llmcontext.Lookup, fieldPaths []string, at time.Time) error {
	bc, err := brokerClient(lookup)
	if err != nil {
		return err
	}
	held, err := listBrokerPaths(bc)
	if err != nil {
		return withExitCodeOperation("record expiry", err)
	}
	n := 0
	for _, p := range fieldPaths {
		if !held[p] {
			continue
		}
		if _, err := brokerPrivileged(bc, "record expiry", brokerapi.Request{Op: brokerapi.OpSecretExpiry, Path: p, ExpiresAt: &at}); err != nil {
			return err
		}
		n++
	}
	if n == 0 {
		return withExitCode(exitcode.OperationFailed, errors.New("[keylatch] error: --expires-at: the connection stores no field to attach an expiry to"))
	}
	return nil
}

func newConnectionShowCmd() *cobra.Command {
	legacy := newDescribeCmd()
	cmd := &cobra.Command{
		Use:   "show <connection>",
		Short: "Show a connection's rules and template, never a value",
		Long: `Show what a connection holds and how it may be used: the fields (masked), the
provider template, the runtime modes and the actions it offers. A custom secret
shows its hosts, paths and injection rule. No value is ever printed.`,
		Example: `  keylatch connection show openai
  keylatch connection show acme --json`,
		Args: cobra.ExactArgs(1),
		RunE: func(c *cobra.Command, args []string) error {
			if s, err := customsecret.Find(paths.CustomSecrets(llmcontext.DefaultLookup), args[0]); err == nil {
				return showCustomSecret(c, s)
			}
			return delegate(c, legacy, args)
		},
	}
	return cmd
}

func newConnectionTestCmd() *cobra.Command {
	single, all := newTestCmd(), newValidateCmd()
	cmd := &cobra.Command{
		Use:   "test [connection]",
		Short: "Test a connection, or every connection when none is named",
		Long: `Test that a connection's credential works against its provider. With no name,
every connection is checked against its provider schema.`,
		Example: `  keylatch connection test openai
  keylatch connection test --strict`,
		Args: cobra.MaximumNArgs(1),
		RunE: func(c *cobra.Command, args []string) error {
			if len(args) == 0 {
				return delegate(c, all, nil)
			}
			return delegate(c, single, args)
		},
	}
	allFlagsFrom(cmd, all)
	return cmd
}

func newConnectionRemoveCmd() *cobra.Command {
	legacy := newDisconnectCmd()
	secretRm := newSecretRmCmd()
	cmd := &cobra.Command{
		Use:   "remove <connection>",
		Short: "Remove a connection and its stored values",
		Long: `Remove a connection: its secret fields, config fields and metadata. A custom
secret is removed with its stored value. The removal cannot be undone.`,
		Example: `  keylatch connection remove openai
  keylatch connection remove acme --force`,
		Args: cobra.ExactArgs(1),
		RunE: func(c *cobra.Command, args []string) error {
			if _, err := customsecret.Find(paths.CustomSecrets(llmcontext.DefaultLookup), args[0]); err == nil {
				return delegate(c, secretRm, args)
			}
			return delegate(c, legacy, args)
		},
	}
	allFlagsFrom(cmd, legacy)
	flagsFrom(cmd, secretRm, "force")
	return cmd
}

func newConnectionRollbackCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "rollback <connection>",
		Short: "Restore a connection's previous credential",
		Long: `Create a new version of each stored field of the connection with the value of
the version before the current one. Version numbers only increase: rolling back
adds a version rather than moving a pointer. Needs a human terminal.`,
		Example: `  keylatch connection rollback openai
  keylatch connection rollback openai --force`,
		Args: cobra.ExactArgs(1),
		RunE: func(c *cobra.Command, args []string) error {
			cfg, env := loadCLIConfig(c), llmcontext.DefaultLookup
			if llmcontext.IsLLMSession(env) {
				return NewSecurityBlock("rollback requires a human terminal. Run outside an LLM session.")
			}
			ns, _ := c.Flags().GetString("namespace")
			tmpl, err := registry.Get(args[0])
			if err != nil {
				return unknownProviderError(args[0])
			}
			force, _ := c.Flags().GetBool("force")
			if !force && !confirmPrompt(c, fmt.Sprintf("Roll %s back to its previous credential? [y/N]: ", args[0])) {
				return withExitCode(exitcode.UserError, errors.New("[keylatch] aborted"))
			}
			n := 0
			for _, f := range tmpl.SecretFields {
				p := connections.SecretFieldPath(ns, tmpl.Category, args[0], f.Name)
				m, err := vault.GetMeta(c.Context(), p, cfg, env)
				if err != nil || m.CurrentVersion < 2 {
					continue
				}
				if err := vault.Rollback(c.Context(), p, m.CurrentVersion-1, cfg, env); err != nil {
					return withExitCode(exitcode.OperationFailed, fmt.Errorf("[keylatch] error: roll back %s: %w", f.Name, err))
				}
				n++
			}
			if n == 0 {
				return withExitCode(exitcode.UserError, fmt.Errorf("[keylatch] error: %s has no earlier version to roll back to", args[0]))
			}
			fmt.Fprintf(c.OutOrStdout(), "[keylatch] rolled back %d field(s) of %s\n", n, args[0])
			return nil
		},
	}
	cmd.Flags().Bool("force", false, "skip the confirmation prompt")
	cmd.Flags().String("namespace", "default", "vault namespace")
	return cmd
}
