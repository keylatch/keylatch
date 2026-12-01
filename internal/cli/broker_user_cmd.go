package cli

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/spf13/cobra"

	"github.com/keylatch/keylatch/internal/audit"
	"github.com/keylatch/keylatch/internal/backend"
	"github.com/keylatch/keylatch/internal/backend/dispatch"
	"github.com/keylatch/keylatch/internal/bootstrap"
	"github.com/keylatch/keylatch/internal/brokerapi"
	"github.com/keylatch/keylatch/internal/config"
	"github.com/keylatch/keylatch/internal/gateway/token"
	"github.com/keylatch/keylatch/internal/llmcontext"
	"github.com/keylatch/keylatch/internal/paths"
	"github.com/keylatch/keylatch/internal/vault"
	vmeta "github.com/keylatch/keylatch/internal/vault/meta"
)

// userSource is the in-user install `broker adopt` moves into the daemon.
type userSource struct {
	cfg config.Config
	env llmcontext.Lookup
}

func newUserSource(c *cobra.Command, env llmcontext.Lookup) *userSource {
	return &userSource{cfg: loadCLIConfig(c), env: env}
}

// Secrets decrypts every secret in the configured backend.
//
// It reads the user's own store directly: adopt runs with the broker
// installed, and the command line's store would send the read to the broker.
// The store holds plain entries, which connection add writes, and versioned
// ones with their metadata, which the vault commands and an export from the
// broker write; both move, and a versioned entry's expiry moves with it.
func (s *userSource) Secrets(ctx context.Context) ([]brokerapi.Item, error) {
	store, err := dispatch.Select(ctx, s.cfg, s.env)
	if err != nil {
		return s.noVault(err)
	}
	entries, err := store.List(ctx, "")
	if err != nil {
		return s.noVault(err)
	}
	metas, err := store.ListMeta(ctx, "")
	if err != nil && !errors.Is(err, backend.ErrNotSupported) {
		return nil, err
	}
	versioned := make(map[string]vmeta.Meta, len(metas))
	for _, m := range metas {
		versioned[m.Path] = m
	}
	var items []brokerapi.Item
	for _, e := range entries {
		if !e.Exists {
			continue
		}
		v, _, err := store.Get(ctx, e.Path)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", e.Path, err)
		}
		// A plain value with a version record keeps the expiry recorded there.
		it := brokerapi.Item{Path: e.Path, Value: v}
		if m, ok := versioned[e.Path]; ok {
			it.ExpiresAt = m.ExpiresAt
			delete(versioned, e.Path)
		}
		items = append(items, it)
	}
	for _, m := range metas {
		if _, ok := versioned[m.Path]; !ok || m.CurrentVersion < 1 {
			continue
		}
		v, _, err := vault.GetVersion(ctx, m.Path, m.CurrentVersion, s.cfg, s.env)
		if errors.Is(err, vault.ErrVersionDeleted) || errors.Is(err, vault.ErrVersionDestroyed) {
			// No current value to move.
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("%s: %w", m.Path, err)
		}
		items = append(items, brokerapi.Item{Path: m.Path, Value: v, ExpiresAt: m.ExpiresAt})
	}
	return items, nil
}

// noVault answers a store that could not be opened. An account that never
// set up a vault, or never finished setting one up, has no secrets to move.
// One that still holds in-user key files is not that: adopt would shred the
// keys of a store it never read.
func (s *userSource) noVault(err error) ([]brokerapi.Item, error) {
	if !errors.Is(err, dispatch.ErrNoBackend) && !errors.Is(err, backend.ErrBootstrapRequired) {
		return nil, err
	}
	if left := inUserLeftovers(s.env); len(left) > 0 {
		return nil, fmt.Errorf("%w; the in-user key files (%s) are still here, so set the vault in your config and run adopt again", err, strings.Join(left, ", "))
	}
	return nil, nil
}

// PolicyFiles returns policy.json and the connection policy documents.
func (s *userSource) PolicyFiles() (map[string][]byte, error) {
	files := map[string][]byte{}
	if b, err := os.ReadFile(paths.Policy(s.env)); err == nil {
		files["policy.json"] = b
	} else if !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	docs, err := os.ReadDir(paths.PolicyDir(s.env))
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	for _, d := range docs {
		if d.IsDir() || !strings.HasSuffix(d.Name(), ".json") {
			continue
		}
		b, err := os.ReadFile(filepath.Join(paths.PolicyDir(s.env), d.Name()))
		if err != nil {
			return nil, err
		}
		files["policy.d/"+d.Name()] = b
	}
	if len(files) == 0 {
		return nil, nil
	}
	if _, ok := files["policy.json"]; !ok {
		files["policy.json"] = []byte(`{"default_deny":true}`)
	}
	return files, nil
}

// AuditHead returns the hash of the in-user chain's last entry, or "" when
// there is no log.
func (s *userSource) AuditHead() (string, error) {
	if _, err := os.Stat(paths.Audit(s.env)); err != nil {
		return "", nil
	}
	keys, err := auditKeysForRead("broker adopt")
	if err != nil {
		return "", err
	}
	defer keys.zero()
	head, err := audit.ReadHead(paths.Audit(s.env), keys.seed)
	if err != nil {
		return "", nil
	}
	return head.Hash, nil
}

// RevokeTokens revokes every live in-user gateway token.
func (s *userSource) RevokeTokens(context.Context) (int, error) {
	store := paths.GatewayTokens(s.env)
	if _, err := os.Stat(store); err != nil {
		return 0, nil
	}
	key, err := LoadGatewaySigningKey(s.env, false)
	if err != nil {
		return 0, nil
	}
	defer clear(key)
	live, err := token.List(token.ListOpts{}, store)
	if err != nil {
		return 0, err
	}
	n := 0
	for _, t := range live {
		if err := token.Revoke(t.ID, store, key); err != nil {
			return n, err
		}
		n++
	}
	return n, nil
}

// Shred overwrites and removes the in-user key material the daemon replaces.
func (s *userSource) Shred() ([]string, error) {
	var gone []string
	for _, f := range []struct{ name, path string }{
		{"identity", paths.KeyringIdentityPath(s.env)},
		{"keyring.json", paths.KeyringPath(s.env)},
		{"keyring.json (legacy)", paths.LegacyKeyringPath(s.env)},
		{"signing.key", paths.GatewaySigningKey(s.env)},
		{"signing.key.enc", paths.GatewaySigningKeyWrapped(s.env)},
		{"audit-salt", paths.AuditSalt(s.env)},
		{"audit-key.enc", paths.AuditKeyWrapped(s.env)},
	} {
		ok, err := shredFile(f.path)
		if err != nil {
			return gone, fmt.Errorf("%s: %w", f.name, err)
		}
		if ok {
			gone = append(gone, f.name)
		}
	}
	return gone, nil
}

// shredFile overwrites a file with zeros before removing it.
func shredFile(path string) (bool, error) {
	info, err := os.Stat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if info.Mode().IsRegular() {
		f, err := os.OpenFile(path, os.O_WRONLY, 0)
		if err != nil {
			return false, err
		}
		_, werr := f.Write(make([]byte, info.Size()))
		serr := f.Sync()
		cerr := f.Close()
		if err := errors.Join(werr, serr, cerr); err != nil {
			return false, err
		}
	}
	return true, os.Remove(path)
}

// userSink restores secrets into an in-user install.
type userSink struct {
	cfg     config.Config
	env     llmcontext.Lookup
	logger  *audit.Logger
	cleanup func()
}

func newUserSink(c *cobra.Command, env llmcontext.Lookup) (*userSink, func(), error) {
	s := &userSink{cfg: loadCLIConfig(c), env: env, cleanup: func() {}}
	return s, func() { s.cleanup() }, nil
}

// Prepare creates the in-user keyring, policy and audit log when missing.
func (s *userSink) Prepare(ctx context.Context) error {
	if _, err := bootstrap.Run(ctx, bootstrap.Options{
		Backend:         "file",
		Env:             s.env,
		Confirm:         true,
		InsecureFileKEK: insecureFileKEKAllowed(),
		Passphrase:      vaultPassphraseOption(),
	}); err != nil {
		return err
	}
	if _, err := ensureDefaultPolicy(); err != nil {
		return err
	}
	l, cleanup, err := requireAuditLogger("broker uninstall --export")
	if err != nil {
		return err
	}
	s.logger, s.cleanup = l, cleanup
	return nil
}

// Put writes one secret as the next version of its path.
func (s *userSink) Put(ctx context.Context, it brokerapi.Item) error {
	ctx = audit.WithEmitter(ctx, audit.AsEmitter(s.logger))
	if _, err := vault.RotateValue(ctx, it.Path, it.Value, vmeta.Meta{}, s.cfg, s.env); err != nil {
		return err
	}
	if it.ExpiresAt == nil {
		return nil
	}
	m, err := vault.GetMeta(ctx, it.Path, s.cfg, s.env)
	if err != nil {
		return err
	}
	m.ExpiresAt = it.ExpiresAt
	return vault.SetMeta(ctx, it.Path, m, s.cfg, s.env)
}
