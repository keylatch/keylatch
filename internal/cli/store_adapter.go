package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/keylatch/keylatch/internal/backend"
	"github.com/keylatch/keylatch/internal/backend/childstore"
	"github.com/keylatch/keylatch/internal/backend/dispatch"
	"github.com/keylatch/keylatch/internal/brokerapi"
	"github.com/keylatch/keylatch/internal/config"
	"github.com/keylatch/keylatch/internal/connections"
	"github.com/keylatch/keylatch/internal/llmcontext"
	"github.com/keylatch/keylatch/internal/paths"
	"github.com/keylatch/keylatch/internal/registry"
)

// dispatchedStore adapts a backend.Backend to the connections.Store interface.
// It selects the backend via dispatch.Select on each call.
//
// dispatchedStore.Get is the central value-bearing read path for
// all CLI commands. Every caller that reads a credential value via this method
// must be gated by one of:
//
//	(a) llmcontext.IsLLMSession guard (blocks in LLM sessions)
//	(b) AsValueBearing wrapper (wraps the Cobra RunE with GuardLLMSession)
//	(c) provably unreachable in LLM sessions (e.g. bootstrap, keyring init
//	    which require a terminal and cannot be invoked by an agent)
//
// Current callers and their guard status:
//   - connections.Test  → cmd_status.go:newTestCmd         → (a) IsLLMSession guard added
//   - connections.Test  → cmd_connect.go                  → (a) connect is blocked in LLM sessions
//   - connections.RunTestStrategy → cmd_connect.go        → same
//   - validate.CheckField → cmd_connect.go               → same (connect blocked)
//   - connections.Store.Get in proxy/server.go           → (c) proxy server; the placeholder listener
//     starts the proxy in the parent CLI process, not the child; the parent process must already
//     have passed the LLM guard in DispatchRunner.Run before arriving here
//
// Any new callers MUST add a guard. If the call site is not value-bearing
// (e.g. reading metadata), prefer backend.GetMeta over backend.Get.
type dispatchedStore struct {
	cfg config.Config
	env llmcontext.Lookup
	// brokerPaths is the set of paths the broker holds for this user, listed
	// once on the first metadata read and kept current by this store's own
	// writes. A metadata read for a path not in it is answered here, so a
	// command that looks for every provider's record asks the broker only for
	// the ones that exist.
	brokerPaths map[string]bool
}

// CustomTemplates returns the lookup that builds a custom connection's
// template from the binding it stored. It reads the binding and the field
// names only, never a secret value.
func CustomTemplates(env llmcontext.Lookup) func(ctx context.Context, name string) (registry.ConnectionTemplate, error) {
	return func(ctx context.Context, name string) (registry.ConnectionTemplate, error) {
		if !connections.ValidCustomName(name) {
			return registry.ConnectionTemplate{}, registry.ErrNoBinding
		}
		cfg := config.Default()
		if loaded, err := config.Load(paths.Config(env)); err == nil {
			cfg = loaded
		}
		return connections.CustomTemplate(ctx, newDispatchedStore(cfg, env), "", name)
	}
}

func newDispatchedStore(cfg config.Config, env llmcontext.Lookup) *dispatchedStore {
	return &dispatchedStore{cfg: cfg, env: env}
}

// brokerStoreActive reports that stored secrets live in the system broker, so
// this process writes through its operations and cannot read values. A verb
// the broker itself runs for the user reads through its store descriptor and
// is not routed back.
func brokerStoreActive(env llmcontext.Lookup) bool {
	if env == nil {
		env = llmcontext.DefaultLookup
	}
	return env(childstore.EnvFD) == "" && brokerInstalled(env)
}

// errBrokerRead is what a CLI process gets when it asks for a value the broker
// keeps: values are used inside the broker's own verbs, never returned.
var errBrokerRead = fmt.Errorf("%w: the system broker does not return stored values to the CLI; use call, run or mint", backend.ErrLocked)

func (s *dispatchedStore) broker() (brokerCaller, bool, error) {
	if !brokerStoreActive(s.env) {
		return nil, false, nil
	}
	c, err := brokerClient(s.env)
	return c, true, err
}

func (s *dispatchedStore) Get(ctx context.Context, path string) ([]byte, backend.Meta, error) {
	if bc, ok, err := s.broker(); ok || err != nil {
		if err != nil {
			return nil, backend.Meta{}, err
		}
		if brokerapi.IsConnectionMetaPath(path) {
			held, err := s.brokerHolds(bc, path)
			if err != nil {
				return nil, backend.Meta{}, err
			}
			if !held {
				return nil, backend.Meta{}, backend.ErrNotFound
			}
			return brokerConnectionMeta(bc, path)
		}
		return nil, backend.Meta{}, errBrokerRead
	}
	b, err := dispatch.Select(ctx, s.cfg, s.env)
	if err != nil {
		return nil, backend.Meta{}, err
	}
	return b.Get(ctx, path)
}

// brokerHolds reports whether the broker holds path for this user, listing the
// user's paths on first use.
func (s *dispatchedStore) brokerHolds(bc brokerCaller, path string) (bool, error) {
	if s.brokerPaths == nil {
		resp, err := bc.Call(brokerapi.Request{Op: brokerapi.OpSecretList})
		if err != nil {
			return false, err
		}
		if !resp.OK {
			return false, brokerFailure("list", resp)
		}
		s.brokerPaths = make(map[string]bool, len(resp.Entries))
		for _, e := range resp.Entries {
			s.brokerPaths[e.Path] = true
		}
	}
	return s.brokerPaths[path], nil
}

// brokerConnectionMeta reads a connection's metadata record from the broker,
// the one record the broker answers a read of: names and states, never a
// value. It comes back in the JSON shape connections stores, so connection
// add, list and status read it as they read the in-user record.
func brokerConnectionMeta(bc brokerCaller, path string) ([]byte, backend.Meta, error) {
	resp, err := bc.Call(brokerapi.Request{Op: brokerapi.OpConnectionMeta, Path: path})
	if err != nil {
		return nil, backend.Meta{}, err
	}
	if !resp.OK || resp.Connection == nil {
		if resp.Code == brokerapi.CodeNotFound {
			return nil, backend.Meta{}, backend.ErrNotFound
		}
		return nil, backend.Meta{}, brokerFailure("connection metadata", resp)
	}
	b, err := json.Marshal(resp.Connection)
	if err != nil {
		return nil, backend.Meta{}, err
	}
	return b, backend.Meta{Path: path, Backend: "broker"}, nil
}

func (s *dispatchedStore) Set(ctx context.Context, path string, value []byte, meta backend.Meta) error {
	if bc, ok, err := s.broker(); ok || err != nil {
		if err != nil {
			return err
		}
		if _, err = brokerPrivileged(bc, "set", brokerapi.Request{Op: brokerapi.OpSecretSet, Path: path, Value: value}); err != nil {
			return err
		}
		if s.brokerPaths != nil {
			s.brokerPaths[path] = true
		}
		return nil
	}
	b, err := dispatch.Select(ctx, s.cfg, s.env)
	if err != nil {
		return err
	}
	return b.Set(ctx, path, value, meta)
}

func (s *dispatchedStore) List(ctx context.Context, prefix string) ([]backend.Entry, error) {
	if bc, ok, err := s.broker(); ok || err != nil {
		if err != nil {
			return nil, err
		}
		resp, err := bc.Call(brokerapi.Request{Op: brokerapi.OpSecretList})
		if err != nil {
			return nil, err
		}
		if !resp.OK {
			return nil, brokerFailure("list", resp)
		}
		var out []backend.Entry
		for _, e := range resp.Entries {
			if strings.HasPrefix(e.Path, prefix) {
				out = append(out, backend.Entry{Meta: backend.Meta{Path: e.Path, Version: e.Version, Backend: "broker"}, Exists: true})
			}
		}
		return out, nil
	}
	b, err := dispatch.Select(ctx, s.cfg, s.env)
	if err != nil {
		return nil, err
	}
	return b.List(ctx, prefix)
}

func (s *dispatchedStore) Delete(ctx context.Context, path string) error {
	if bc, ok, err := s.broker(); ok || err != nil {
		if err != nil {
			return err
		}
		if _, err = brokerPrivileged(bc, "delete", brokerapi.Request{Op: brokerapi.OpSecretDelete, Path: path}); err != nil {
			return err
		}
		delete(s.brokerPaths, path)
		return nil
	}
	b, err := dispatch.Select(ctx, s.cfg, s.env)
	if err != nil {
		return err
	}
	return b.Delete(ctx, path)
}
