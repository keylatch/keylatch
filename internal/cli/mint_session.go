package cli

import (
	"context"
	"fmt"

	"github.com/keylatch/keylatch/internal/audit"
	"github.com/keylatch/keylatch/internal/broker/strategies"
	"github.com/keylatch/keylatch/internal/config"
	"github.com/keylatch/keylatch/internal/connections"
	"github.com/keylatch/keylatch/internal/llmcontext"
	"github.com/keylatch/keylatch/internal/mintsession"
	"github.com/keylatch/keylatch/internal/paths"
	"github.com/keylatch/keylatch/internal/policy/mint"
	"github.com/keylatch/keylatch/internal/providermint"
	"github.com/keylatch/keylatch/internal/registry"
)

// NewMintSessions returns the minter the daemon uses for placeholder sessions.
// It reads key material from the configured store and the mint policy from the
// operator's own config file, as the mint command does.
func NewMintSessions(lookup llmcontext.Lookup, em audit.Emitter) *mintsession.Minter {
	cfg := config.Default()
	if loaded, err := config.Load(paths.Config(lookup)); err == nil {
		cfg = loaded
	}
	return mintsession.New(mintsession.Config{
		Store:   newDispatchedStore(cfg, lookup),
		APIBase: strategies.DefaultGitHubAPIBase,
		Policy:  operatorConfig,
		Audit:   em,
	})
}

// ProviderSessions opens the placeholder-session credentials of GCP, Azure and
// OAuth connections. Like NewMintSessions it reads key material from the
// configured store and the mint policy from the operator's own config file.
type ProviderSessions struct {
	store connections.Store
	audit audit.Emitter
}

// NewProviderSessions returns the opener the daemon uses for provider tokens.
func NewProviderSessions(lookup llmcontext.Lookup, em audit.Emitter) *ProviderSessions {
	cfg := config.Default()
	if loaded, err := config.Load(paths.Config(lookup)); err == nil {
		cfg = loaded
	}
	return &ProviderSessions{store: newDispatchedStore(cfg, lookup), audit: em}
}

// Open checks the connection's mint policy for the caller and returns the
// credential that mints on first use.
func (p *ProviderSessions) Open(ctx context.Context, tmpl registry.ConnectionTemplate, connection string, caller mint.CallerKind) (*providermint.Session, error) {
	cfg, err := operatorConfig()
	if err != nil {
		return nil, fmt.Errorf("%w: the mint policy cannot be read: %v", mint.ErrDenied, err)
	}
	return providermint.Open(ctx, providermint.Request{
		Store: p.store, Template: tmpl, Config: cfg, Connection: connection, Namespace: "default",
		Caller: caller, Audit: p.audit, Policy: operatorConfig,
	})
}
