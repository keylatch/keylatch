package brokerd

import (
	"context"
	"errors"
	"fmt"
	"log/slog"

	"github.com/keylatch/keylatch/internal/adapter"
	"github.com/keylatch/keylatch/internal/backend"
	"github.com/keylatch/keylatch/internal/backend/brokerstore"
	"github.com/keylatch/keylatch/internal/connections"
	"github.com/keylatch/keylatch/internal/control"
	"github.com/keylatch/keylatch/internal/placeholder"
	"github.com/keylatch/keylatch/internal/registry"
)

// partitionSessions are the tier D3 (placeholder) and D4 (adapter) managers of
// one partition. Their swap proxies and protocol adapters run in the broker
// account, so the real value and the session CA key live in broker memory and
// never reach a user-owned process. The child gets placeholders and trusts the
// session CA through the per-run bundle the client writes. Each run's proxy is
// reached through the client's own loopback listener on an ephemeral port.
type partitionSessions struct {
	placeholders *placeholder.Manager
	adapters     *adapter.Manager
}

// newPartitionSessions builds the managers over the partition's own store. A
// manager that cannot start is left nil: that tier is then refused for the
// partition instead of the whole partition failing.
func (s *Server) newPartitionSessions(uid uint32, store *brokerstore.Store) *partitionSessions {
	resolver := storeResolver{store: store}
	var ps partitionSessions
	var err error
	if ps.placeholders, err = placeholder.NewManager(placeholder.Config{Resolver: resolver, Audit: s.cfg.Audit, Upstream: s.upstream}); err != nil {
		slog.Warn("placeholder tier unavailable for partition", "uid", uid, "error", err)
	}
	if ps.adapters, err = adapter.NewManager(adapter.Config{Resolver: resolver, Audit: s.cfg.Audit, Upstream: s.upstream, TLS: s.dbTLS}); err != nil {
		slog.Warn("protocol adapters unavailable for partition", "uid", uid, "error", err)
	}
	return &ps
}

func (ps *partitionSessions) apply(c *control.Config, store *brokerstore.Store) {
	c.Placeholders = ps.placeholders
	c.Adapters = ps.adapters
	c.Custom = customTemplates(store)
	c.IgnoreUpstreamProxy = true
}

func (ps *partitionSessions) close() {
	if ps.placeholders != nil {
		ps.placeholders.Close()
	}
	if ps.adapters != nil {
		ps.adapters.Close()
	}
}

// storeResolver reads a connection's field from the partition's store at the
// moment the proxy or adapter needs it.
type storeResolver struct{ store *brokerstore.Store }

func (r storeResolver) Resolve(ctx context.Context, connection, field string) ([]byte, error) {
	path := ""
	if tmpl, err := registry.Get(connection); err == nil {
		if tmpl.IsMinted(field) {
			return nil, fmt.Errorf("%s.%s is minted at use time and is not stored", connection, field)
		}
		path = connections.SecretFieldPath("default", tmpl.Category, connection, field)
	} else if connections.ValidCustomName(connection) {
		path = connections.CustomSecretPath("", connection, field)
	} else {
		return nil, err
	}
	v, _, err := r.store.Get(ctx, path)
	return v, err
}

// customTemplates builds a custom connection's template from the partition's
// own store.
func customTemplates(store *brokerstore.Store) func(context.Context, string) (registry.ConnectionTemplate, error) {
	return func(ctx context.Context, name string) (registry.ConnectionTemplate, error) {
		if !connections.ValidCustomName(name) {
			return registry.ConnectionTemplate{}, registry.ErrNoBinding
		}
		return connections.CustomTemplate(ctx, readOnlyStore{store}, "", name)
	}
}

var errReadOnly = errors.New("brokerd: the template lookup does not write")

// readOnlyStore lets the connection package read through a partition store. It
// exposes Get and List; the write methods the interface needs always refuse.
type readOnlyStore struct{ s *brokerstore.Store }

func (r readOnlyStore) Get(ctx context.Context, path string) ([]byte, backend.Meta, error) {
	return r.s.Get(ctx, path)
}

func (r readOnlyStore) List(ctx context.Context, prefix string) ([]backend.Entry, error) {
	return r.s.List(ctx, prefix)
}

func (readOnlyStore) Set(context.Context, string, []byte, backend.Meta) error { return errReadOnly }
func (readOnlyStore) Delete(context.Context, string) error                    { return errReadOnly }
