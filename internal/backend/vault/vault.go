// Package vault implements the Backend interface using HashiCorp Vault KV secrets.
//
// Security invariants:
//   - Never log plaintext secret values; use HMAC of path for audit.
//   - AppRole tokens are revoked on Close.
package vault

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"time"

	vaultapi "github.com/hashicorp/vault/api"

	"github.com/keylatch/keylatch/internal/backend"
	vmeta "github.com/keylatch/keylatch/internal/vault/meta"
)

// compile-time interface check.
var _ backend.Backend = (*VaultBackend)(nil)

// Options configures a VaultBackend.
type Options struct {
	Address   string
	Token     string
	RoleID    string
	SecretID  string
	Mount     string // default "secret"
	KVVersion int    // 1 or 2; default 2
	Namespace string // Vault Enterprise namespace; empty = omit

	// HTTPClient allows injecting a custom HTTP client (used in tests).
	HTTPClient *http.Client
}

// VaultBackend implements backend.Backend using HashiCorp Vault KV secrets.
type VaultBackend struct {
	opts         Options
	client       *vaultapi.Client
	appRoleToken bool // true when token was obtained via AppRole login
}

// Open creates and configures a VaultBackend, performing AppRole login if credentials are set.
//
// The client is built from Options alone. The Vault SDK reads VAULT_TOKEN,
// VAULT_ADDR, VAULT_NAMESPACE, VAULT_HEADERS, VAULT_SKIP_VERIFY and similar
// variables by itself; none of them reaches this backend, so a credential or
// TLS setting in the environment cannot bypass credential_ref and
// allow_env_credentials (resolved by the dispatcher).
func Open(opts Options) (*VaultBackend, error) {
	if opts.Mount == "" {
		opts.Mount = "secret"
	}
	if opts.KVVersion == 0 {
		opts.KVVersion = 2
	}
	if opts.KVVersion != 1 && opts.KVVersion != 2 {
		return nil, fmt.Errorf("vault backend: kv_version must be 1 or 2, got %d", opts.KVVersion)
	}
	if opts.Address == "" {
		opts.Address = "http://127.0.0.1:8200"
	}
	opts.Address = strings.TrimRight(opts.Address, "/")
	if err := backend.CheckEndpoint(opts.Address); err != nil {
		return nil, fmt.Errorf("vault backend: address: %w", err)
	}
	if strings.Contains(opts.Mount, "..") || strings.Trim(opts.Mount, "/") == "" {
		return nil, fmt.Errorf("vault backend: invalid mount %q", opts.Mount)
	}
	opts.Mount = strings.Trim(opts.Mount, "/")

	httpClient := opts.HTTPClient
	if httpClient == nil {
		httpClient = &http.Client{
			Transport: &http.Transport{
				Proxy:               http.ProxyFromEnvironment,
				TLSClientConfig:     &tls.Config{MinVersion: tls.VersionTLS12},
				TLSHandshakeTimeout: 10 * time.Second,
				ForceAttemptHTTP2:   true,
			},
		}
	}
	// The SDK has its own redirect handling; never let net/http follow one
	// and resend the token elsewhere.
	httpClient.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }

	cfg := &vaultapi.Config{
		Address:    opts.Address,
		HttpClient: httpClient,
		Timeout:    30 * time.Second,
		MaxRetries: 2,
	}
	client, err := vaultapi.NewClient(cfg)
	if err != nil {
		return nil, fmt.Errorf("vault backend: create client: %w", err)
	}
	// NewClient picks these up from the environment; drop them.
	client.ClearToken()
	client.ClearNamespace()
	client.SetHeaders(http.Header{vaultapi.RequestHeaderName: []string{"true"}})

	if opts.Namespace != "" {
		client.SetNamespace(opts.Namespace)
	}

	b := &VaultBackend{opts: opts, client: client}

	// AppRole auth: if both RoleID and SecretID are set, login now.
	if opts.RoleID != "" && opts.SecretID != "" {
		token, err := b.appRoleLogin(context.Background())
		if err != nil {
			return nil, fmt.Errorf("vault backend: AppRole login: %w", err)
		}
		client.SetToken(token)
		b.appRoleToken = true
	} else if opts.Token != "" {
		client.SetToken(opts.Token)
	}

	return b, nil
}

// appRoleLogin exchanges RoleID+SecretID for a Vault token.
func (b *VaultBackend) appRoleLogin(ctx context.Context) (string, error) {
	payload := map[string]string{
		"role_id":   b.opts.RoleID,
		"secret_id": b.opts.SecretID,
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return "", err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost,
		b.opts.Address+"/v1/auth/approle/login",
		strings.NewReader(string(body)))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/json")
	if b.opts.Namespace != "" {
		req.Header.Set("X-Vault-Namespace", b.opts.Namespace)
	}

	resp, err := b.client.CloneConfig().HttpClient.Do(req)
	if err != nil {
		return "", fmt.Errorf("AppRole login request: %w", err)
	}
	defer resp.Body.Close() //nolint:errcheck

	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("AppRole login: HTTP %d", resp.StatusCode)
	}

	var result struct {
		Auth struct {
			ClientToken string `json:"client_token"`
		} `json:"auth"`
	}
	raw, err := backend.ReadLimited(resp.Body)
	if err != nil {
		return "", fmt.Errorf("AppRole login: read response: %w", err)
	}
	if err := json.Unmarshal(raw, &result); err != nil {
		return "", fmt.Errorf("AppRole login: decode response: %w", err)
	}
	if result.Auth.ClientToken == "" {
		return "", fmt.Errorf("AppRole login: no client_token in response")
	}
	return result.Auth.ClientToken, nil
}

// Name implements backend.Backend.
func (b *VaultBackend) Name() string { return "vault" }

// Capabilities implements backend.Backend.
func (b *VaultBackend) Capabilities() []backend.Capability {
	return []backend.Capability{
		backend.CapList,
		backend.CapNetworkedFetch,
	}
}

// ID returns a stable unique identifier for this backend instance.
func (b *VaultBackend) ID() string {
	if b.opts.Namespace != "" {
		return fmt.Sprintf("vault:%s/%s", b.opts.Address, b.opts.Namespace)
	}
	return fmt.Sprintf("vault:%s", b.opts.Address)
}

// secretPath returns the Vault KV path for the given key.
// KV v2: <mount>/data/<path>; KV v1: <mount>/<path>.
func (b *VaultBackend) secretPath(path string) string {
	if b.opts.KVVersion == 2 {
		return fmt.Sprintf("%s/data/%s", b.opts.Mount, path)
	}
	return fmt.Sprintf("%s/%s", b.opts.Mount, path)
}

// Get retrieves a secret from Vault. Every call reads Vault; nothing is cached.
func (b *VaultBackend) Get(ctx context.Context, path string) ([]byte, backend.Meta, error) {
	if err := checkPath(path); err != nil {
		return nil, backend.Meta{}, err
	}
	if b.opts.KVVersion == 1 {
		return b.getV1(ctx, path)
	}

	// KV v2 path.
	secret, err := b.client.KVv2(b.opts.Mount).Get(ctx, path)
	if err != nil {
		if isVaultNotFound(err) {
			return nil, backend.Meta{}, fmt.Errorf("%w: %s", backend.ErrNotFound, path)
		}
		return nil, backend.Meta{}, fmt.Errorf("vault Get %q: %w", b.secretPath(path), err)
	}

	if secret == nil || secret.Data == nil {
		return nil, backend.Meta{}, fmt.Errorf("%w: %s", backend.ErrNotFound, path)
	}

	val, err := extractValue(secret.Data)
	if err != nil {
		return nil, backend.Meta{}, fmt.Errorf("vault Get %q: %w", path, err)
	}

	m := backend.Meta{
		Path:    path,
		Backend: "vault",
		Version: 1,
	}
	if secret.VersionMetadata != nil && secret.VersionMetadata.Version > 0 {
		m.Version = secret.VersionMetadata.Version
	}
	return val, m, nil
}

// getV1 fetches a secret from a KV v1 mount.
func (b *VaultBackend) getV1(ctx context.Context, path string) ([]byte, backend.Meta, error) {
	kvPath := fmt.Sprintf("%s/%s", b.opts.Mount, path)
	logical := b.client.Logical()
	secret, err := logical.ReadWithContext(ctx, kvPath)
	if err != nil {
		if isVaultNotFound(err) {
			return nil, backend.Meta{}, fmt.Errorf("%w: %s", backend.ErrNotFound, path)
		}
		return nil, backend.Meta{}, fmt.Errorf("vault Get v1 %q: %w", kvPath, err)
	}
	if secret == nil || secret.Data == nil {
		return nil, backend.Meta{}, fmt.Errorf("%w: %s", backend.ErrNotFound, path)
	}

	val, err := extractValue(secret.Data)
	if err != nil {
		return nil, backend.Meta{}, fmt.Errorf("vault Get v1 %q: %w", path, err)
	}
	m := backend.Meta{Path: path, Backend: "vault", Version: 1}
	return val, m, nil
}

// Set writes a secret to Vault under the field "value". On KV v2 it adds a
// version; earlier versions stay recoverable in Vault.
func (b *VaultBackend) Set(ctx context.Context, path string, value []byte, _ backend.Meta) error {
	if err := checkPath(path); err != nil {
		return err
	}
	data := map[string]interface{}{"value": string(value)}
	if b.opts.KVVersion == 2 {
		_, err := b.client.KVv2(b.opts.Mount).Put(ctx, path, data)
		if err != nil {
			return fmt.Errorf("vault Set %q: %w", path, err)
		}
		return nil
	}
	kvPath := fmt.Sprintf("%s/%s", b.opts.Mount, path)
	_, err := b.client.Logical().WriteWithContext(ctx, kvPath, data)
	if err != nil {
		return fmt.Errorf("vault Set v1 %q: %w", path, err)
	}
	return nil
}

// Delete removes a secret from Vault. On KV v2 it soft-deletes the latest
// version, which Vault can undelete; the path stops resolving at once.
func (b *VaultBackend) Delete(ctx context.Context, path string) error {
	if err := checkPath(path); err != nil {
		return err
	}
	if b.opts.KVVersion == 2 {
		if err := b.client.KVv2(b.opts.Mount).Delete(ctx, path); err != nil {
			if isVaultNotFound(err) {
				return fmt.Errorf("%w: %s", backend.ErrNotFound, path)
			}
			return fmt.Errorf("vault Delete %q: %w", path, err)
		}
		return nil
	}
	kvPath := fmt.Sprintf("%s/%s", b.opts.Mount, path)
	_, err := b.client.Logical().DeleteWithContext(ctx, kvPath)
	if err != nil {
		if isVaultNotFound(err) {
			return fmt.Errorf("%w: %s", backend.ErrNotFound, path)
		}
		return fmt.Errorf("vault Delete v1 %q: %w", path, err)
	}
	return nil
}

// maxListEntries bounds a recursive List so a huge mount cannot exhaust memory.
const maxListEntries = 10000

// List returns metadata-only entries under the given prefix, walking
// sub-folders. Paths are full secret paths relative to the mount; folders
// are not entries. No value is read.
func (b *VaultBackend) List(ctx context.Context, prefix string) ([]backend.Entry, error) {
	prefix = strings.Trim(prefix, "/")
	if strings.Contains("/"+prefix+"/", "/../") || strings.Contains("/"+prefix+"/", "/./") {
		return nil, fmt.Errorf("invalid vault list prefix %q", prefix)
	}
	var entries []backend.Entry
	queue := []string{prefix}
	for len(queue) > 0 {
		dir := queue[0]
		queue = queue[1:]
		keys, err := b.listDir(ctx, dir)
		if err != nil {
			if dir == prefix {
				return nil, fmt.Errorf("vault List %q: %w", prefix, err)
			}
			return nil, fmt.Errorf("vault List %q: %w", dir, err)
		}
		for _, ks := range keys {
			p := ks
			if dir != "" {
				p = dir + "/" + ks
			}
			if strings.HasSuffix(ks, "/") {
				queue = append(queue, strings.TrimSuffix(p, "/"))
				continue
			}
			entries = append(entries, backend.Entry{
				Meta:   backend.Meta{Path: p, Backend: "vault"},
				Exists: true,
			})
			if len(entries) > maxListEntries {
				return nil, fmt.Errorf("vault List %q: more than %d secrets; narrow the prefix", prefix, maxListEntries)
			}
		}
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Path < entries[j].Path })
	return entries, nil
}

// listDir lists one folder level. A missing folder is empty.
func (b *VaultBackend) listDir(ctx context.Context, dir string) ([]string, error) {
	listPath := b.opts.Mount
	if b.opts.KVVersion == 2 {
		listPath = fmt.Sprintf("%s/metadata", b.opts.Mount)
	}
	if dir != "" {
		listPath = fmt.Sprintf("%s/%s", listPath, dir)
	}
	secret, err := b.client.Logical().ListWithContext(ctx, listPath)
	if err != nil {
		if isVaultNotFound(err) {
			return nil, nil
		}
		return nil, err
	}
	if secret == nil || secret.Data == nil {
		return nil, nil
	}
	raw, ok := secret.Data["keys"].([]interface{})
	if !ok {
		return nil, nil
	}
	keys := make([]string, 0, len(raw))
	for _, k := range raw {
		ks, ok := k.(string)
		if !ok || ks == "" || ks == "/" || strings.Contains(ks, "..") {
			continue
		}
		keys = append(keys, ks)
	}
	return keys, nil
}

// GetMeta is not supported by this backend.
func (b *VaultBackend) GetMeta(_ context.Context, _ string) (vmeta.Meta, error) {
	return vmeta.Meta{}, backend.ErrNotSupported
}

// SetMeta is not supported by this backend.
func (b *VaultBackend) SetMeta(_ context.Context, _ string, _ vmeta.Meta) error {
	return backend.ErrNotSupported
}

// ListMeta is not supported by this backend.
func (b *VaultBackend) ListMeta(_ context.Context, _ string) ([]vmeta.Meta, error) {
	return nil, backend.ErrNotSupported
}

// GetVersioned is not supported by this backend.
func (b *VaultBackend) GetVersioned(_ context.Context, _ string, _ int) ([]byte, error) {
	return nil, backend.ErrNotSupported
}

// SetVersioned is not supported by this backend.
func (b *VaultBackend) SetVersioned(_ context.Context, _ string, _ int, _ []byte) error {
	return backend.ErrNotSupported
}

// DeleteVersioned is not supported by this backend.
func (b *VaultBackend) DeleteVersioned(_ context.Context, _ string, _ int) error {
	return backend.ErrNotSupported
}

// Close revokes the AppRole token if one was obtained via AppRole login.
func (b *VaultBackend) Close() error {
	if !b.appRoleToken || b.client.Token() == "" {
		return nil
	}
	// Best-effort token revocation — ignore errors.
	_ = b.client.Auth().Token().RevokeSelfWithContext(context.Background(), b.client.Token())
	return nil
}

// extractValue returns the "value" field from Vault secret data. A secret
// without one is read only when it holds exactly one field and that field is
// a string; with several fields the choice would depend on map order, so it
// is refused and the caller is told to add a "value" field.
func extractValue(data map[string]interface{}) ([]byte, error) {
	if v, ok := data["value"]; ok {
		s, ok := v.(string)
		if !ok {
			return nil, fmt.Errorf("value field is not a string")
		}
		return []byte(s), nil
	}
	if len(data) == 1 {
		for _, v := range data {
			if s, ok := v.(string); ok {
				return []byte(s), nil
			}
		}
		return nil, fmt.Errorf("the only field is not a string")
	}
	if len(data) == 0 {
		return nil, fmt.Errorf("no string value found in secret data")
	}
	fields := make([]string, 0, len(data))
	for k := range data {
		fields = append(fields, k)
	}
	sort.Strings(fields)
	return nil, fmt.Errorf("secret has fields %s and no \"value\" field: store the credential under \"value\"", strings.Join(fields, ", "))
}

// isVaultNotFound reports whether a Vault API error means the secret does not
// exist: the SDK's ErrSecretNotFound or an HTTP 404. A 403 is never not-found.
func isVaultNotFound(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, vaultapi.ErrSecretNotFound) {
		return true
	}
	var re *vaultapi.ResponseError
	return errors.As(err, &re) && re.StatusCode == http.StatusNotFound
}

// checkPath refuses a path that Vault would resolve outside the mount or
// that names a folder rather than a secret.
func checkPath(path string) error {
	if path == "" || strings.HasPrefix(path, "/") || strings.HasSuffix(path, "/") {
		return fmt.Errorf("invalid vault path %q", path)
	}
	for _, seg := range strings.Split(path, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return fmt.Errorf("invalid vault path %q", path)
		}
	}
	return nil
}
