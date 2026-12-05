package brokerd

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"path/filepath"
	"time"

	"github.com/keylatch/keylatch/internal/adapter"
	"github.com/keylatch/keylatch/internal/backend"
	"github.com/keylatch/keylatch/internal/backend/brokerstore"
	"github.com/keylatch/keylatch/internal/connections"
	"github.com/keylatch/keylatch/internal/contained"
	"github.com/keylatch/keylatch/internal/control"
	"github.com/keylatch/keylatch/internal/paths"
	"github.com/keylatch/keylatch/internal/placeholder"
	"github.com/keylatch/keylatch/internal/registry"
)

// sessionLease is how long a placeholder or adapter session lives without a
// renewal from the run that holds it.
const sessionLease = 5 * time.Minute

// partitionSessions are the placeholder and adapter runtime managers, and the
// contained runtime's configuration, of one partition. Their swap proxies,
// protocol adapters and egress proxies run in the broker account, so the real
// value and the session CA key live in broker memory and never reach a
// user-owned process. The child gets placeholders and trusts the session CA
// through the per-run bundle the client writes. Each placeholder or adapter run's
// proxy is reached through the client's own loopback listener on an ephemeral
// port.
type partitionSessions struct {
	placeholders *placeholder.Manager
	adapters     *adapter.Manager
	contained    *control.ContainedConfig
	containedWhy string
}

// newPartitionSessions builds the managers over the partition's own store. A
// manager that cannot start is left nil: that runtime is then refused for the
// partition instead of the whole partition failing.
func (s *Server) newPartitionSessions(uid uint32, store *brokerstore.Store) *partitionSessions {
	resolver := storeResolver{store: store}
	var ps partitionSessions
	var err error
	if ps.placeholders, err = placeholder.NewManager(placeholder.Config{Resolver: resolver, Audit: s.cfg.Audit, Upstream: s.upstream, Lease: sessionLease}); err != nil {
		slog.Warn("placeholder runtime unavailable for partition", "uid", uid, "error", err)
	}
	if ps.adapters, err = adapter.NewManager(adapter.Config{Resolver: resolver, Audit: s.cfg.Audit, Upstream: s.upstream, TLS: s.dbTLS, Lease: sessionLease}); err != nil {
		slog.Warn("protocol adapters unavailable for partition", "uid", uid, "error", err)
	}
	ps.contained, ps.containedWhy = s.containedConfig(uid, resolver)
	return &ps
}

// containedConfig serves the contained runtime from the broker account. The
// sandbox starts as the user the run is for, through the platform's sandbox
// helper, and the egress proxy and the placeholder session run in the broker's
// memory, so the real value never reaches the sandbox or a process of the user.
// The run's private directories sit under the partition's state, which only the
// broker reads. The user's home is the one the sandbox keeps credentials out of;
// without it the runtime is refused for the partition.
//
// When it is refused, the second result says why, for the caller to be told.
func (s *Server) containedConfig(uid uint32, resolver storeResolver) (*control.ContainedConfig, string) {
	refuse := func(why string, a ...any) (*control.ContainedConfig, string) {
		slog.Warn("contained runtime unavailable for partition: "+why, append(a, "uid", uid)...)
		return nil, why
	}
	launcher := containedLauncher()
	if launcher == nil {
		return refuse(containedUnsupported)
	}
	if s.cfg.Home == nil {
		return refuse("this broker was started without a way to read an account's home directory")
	}
	home, err := s.cfg.Home(uid)
	if err != nil || !filepath.IsAbs(home) {
		return refuse("the broker cannot tell where your account's home directory is, and keeps credentials out of the sandbox by it", "home", home, "error", err)
	}
	cc := &control.ContainedConfig{
		Launcher:      launcher,
		Values:        resolver.Resolve,
		StateDir:      filepath.Join(s.PartitionDir(uid), "runs"),
		Home:          home,
		DenyPaths:     append(paths.BrokerStateRoots(), s.cfg.StateRoot),
		CallerPaths:   true,
		NoLimits:      runLimitsUnavailable,
		ReadOnly:      contained.ToolchainCaches(home),
		Dial:          s.upstream.Dial,
		UpstreamRoots: s.upstream.Roots,
	}
	if s.upstream.Lookup != nil {
		cc.Resolver = lookupResolver(s.upstream.Lookup)
	}
	if t := testEgressOverride(); t != nil {
		cc.Resolver, cc.Dial, cc.UpstreamRoots = t.resolver, t.dial, t.roots
	}
	return cc, ""
}

// lookupResolver adapts the swap proxy's name lookup seam to the egress proxy.
type lookupResolver func(ctx context.Context, host string) ([]net.IP, error)

func (f lookupResolver) LookupNetIP(ctx context.Context, _, host string) ([]netip.Addr, error) {
	ips, err := f(ctx, host)
	if err != nil {
		return nil, err
	}
	out := make([]netip.Addr, 0, len(ips))
	for _, ip := range ips {
		if a, ok := netip.AddrFromSlice(ip); ok {
			out = append(out, a.Unmap())
		}
	}
	return out, nil
}

func (ps *partitionSessions) apply(c *control.Config, store *brokerstore.Store) {
	c.Placeholders = ps.placeholders
	c.Adapters = ps.adapters
	c.Contained, c.ContainedUnavailable = ps.contained, ps.containedWhy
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
