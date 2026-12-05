package main

import (
	"context"
	"fmt"

	"github.com/keylatch/keylatch/internal/audit"
	"github.com/keylatch/keylatch/internal/cli"
	"github.com/keylatch/keylatch/internal/config"
	"github.com/keylatch/keylatch/internal/connections"
	"github.com/keylatch/keylatch/internal/control"
	"github.com/keylatch/keylatch/internal/llmcontext"
	"github.com/keylatch/keylatch/internal/mintsession"
	"github.com/keylatch/keylatch/internal/paths"
	"github.com/keylatch/keylatch/internal/placeholder"
	"github.com/keylatch/keylatch/internal/policy/mint"
	"github.com/keylatch/keylatch/internal/providermint"
	"github.com/keylatch/keylatch/internal/registry"
	"github.com/keylatch/keylatch/internal/vault"
)

// vaultResolver reads a connection's secret field from the configured backend
// at the moment the proxy substitutes it.
type vaultResolver struct {
	cfg config.Config
	env llmcontext.Lookup
	log audit.Emitter
}

func (r vaultResolver) value(ctx context.Context, connection, field string) ([]byte, error) {
	return r.Resolve(ctx, connection, field)
}

func (r vaultResolver) Resolve(ctx context.Context, connection, field string) ([]byte, error) {
	tmpl, err := registry.Get(connection)
	if err != nil {
		if !connections.ValidCustomName(connection) {
			return nil, err
		}
		return vault.Get(audit.WithEmitter(ctx, r.log), connections.CustomSecretPath("", connection, field), r.cfg, r.env)
	}
	if tmpl.IsMinted(field) {
		return nil, fmt.Errorf("%s.%s is minted at use time and is not stored", connection, field)
	}
	category := tmpl.Category
	if category == "" {
		category = "ai"
	}
	ctx = audit.WithEmitter(ctx, r.log)
	return vault.Get(ctx, "default/"+category+"/"+connection+"/"+field, r.cfg, r.env)
}

// newPlaceholders opens the audit log and builds the manager that serves the
// placeholder runtime, with the function that opens minted credentials for it. The returned
// function releases the audit log.
func newPlaceholders(env llmcontext.Lookup) (*placeholder.Manager, control.MintFunc, func(), error) {
	logger, closeLog, err := cli.OpenAuditLogger()
	if err != nil {
		return nil, nil, nil, fmt.Errorf("audit log: %w", err)
	}
	cfg := config.Default()
	if loaded, err := config.Load(paths.Config(env)); err == nil {
		cfg = loaded
	}
	em := audit.AsEmitter(logger)
	mgr, err := placeholder.NewManager(placeholder.Config{Resolver: vaultResolver{cfg: cfg, env: env, log: em}, Audit: em, Lease: placeholder.DefaultRunLease})
	if err != nil {
		closeLog()
		return nil, nil, nil, err
	}
	return mgr, mintFunc(cli.NewMintSessions(env, em), cli.NewProviderSessions(env, em).Open), func() { mgr.Close(); closeLog() }, nil
}

// providerGitHubApp is the template whose tokens mintsession mints.
const providerGitHubApp = "github-app"

// providerOpener opens the credential of a GCP, Azure or OAuth connection.
type providerOpener func(ctx context.Context, tmpl registry.ConnectionTemplate, connection string, caller mint.CallerKind) (*providermint.Session, error)

// mintFunc opens the credential behind a minting connection, by provider.
func mintFunc(m *mintsession.Minter, open providerOpener) control.MintFunc {
	return func(ctx context.Context, kind control.Kind, rr *control.RunRequest) (placeholder.Credential, error) {
		tmpl, err := registry.Get(rr.Connection)
		if err != nil {
			return nil, fmt.Errorf("%w: connection %q cannot be served through placeholders", mintsession.ErrUsage, rr.Connection)
		}
		caller := mint.CallerKind(kind)
		switch tmpl.Provider {
		case providerGitHubApp:
			cred, err := m.Open(ctx, mintsession.Request{
				Connection:  rr.Connection,
				Repository:  rr.Repository,
				Permissions: rr.Permissions,
				Caller:      caller,
			})
			if err != nil {
				return nil, err
			}
			return cred, nil
		case providermint.ProviderGCP, providermint.ProviderAzure, providermint.ProviderOAuth:
			cred, err := open(ctx, tmpl, rr.Connection, caller)
			if err != nil {
				return nil, err
			}
			return cred, nil
		}
		return nil, fmt.Errorf("%w: connection %q cannot be served through placeholders", mintsession.ErrUsage, rr.Connection)
	}
}
