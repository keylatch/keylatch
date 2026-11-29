// Package infisical implements the Backend interface using the Infisical API v3.
// Uses net/http directly — no SDK.
//
// Security invariants:
//   - Never log plaintext secret values; use HMAC of path for audit.
//   - The cached access token is held in a zeroable buffer, refreshed on 401
//     and wiped on Close. Request-scoped copies (the Authorization header)
//     remain until garbage collection.
package infisical

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/keylatch/keylatch/internal/backend"
	vmeta "github.com/keylatch/keylatch/internal/vault/meta"
)

// compile-time interface check.
var _ backend.Backend = (*InfisicalBackend)(nil)

const defaultBaseURL = "https://app.infisical.com"

// ErrForbidden means Infisical refused the identity access to the secret or
// project (HTTP 403). It is not "secret not found".
var ErrForbidden = errors.New("infisical: access denied")

// ErrRateLimited means Infisical throttled the request (HTTP 429).
var ErrRateLimited = errors.New("infisical: rate limited")

// ErrClosed is returned by a backend used after Close.
var ErrClosed = errors.New("infisical: backend closed")

// statusErr maps a failed response to an error that names only the status.
func statusErr(code int) error {
	switch code {
	case http.StatusForbidden:
		return fmt.Errorf("%w: HTTP %d", ErrForbidden, code)
	case http.StatusTooManyRequests:
		return fmt.Errorf("%w: HTTP %d", ErrRateLimited, code)
	}
	return fmt.Errorf("HTTP %d", code)
}

// Options configures an InfisicalBackend.
type Options struct {
	BaseURL      string // default "https://app.infisical.com"
	ClientID     string
	ClientSecret string
	WorkspaceID  string
	Environment  string
	SecretPath   string // default "/"

	// HTTPClient allows injecting a custom HTTP client (used in tests).
	HTTPClient *http.Client
}

// InfisicalBackend implements backend.Backend using the Infisical API v3.
type InfisicalBackend struct {
	opts       Options
	httpClient *http.Client
	host       string

	mu          sync.Mutex
	accessToken []byte
	closed      bool
}

// Open creates and configures an InfisicalBackend.
func Open(opts Options) (*InfisicalBackend, error) {
	if opts.BaseURL == "" {
		opts.BaseURL = defaultBaseURL
	}
	if opts.SecretPath == "" {
		opts.SecretPath = "/"
	}

	if err := backend.CheckEndpoint(opts.BaseURL); err != nil {
		return nil, fmt.Errorf("infisical backend: base_url: %w", err)
	}

	httpClient := opts.HTTPClient
	if httpClient == nil {
		httpClient = backend.NewHTTPClient(30 * time.Second)
	}

	u, err := url.Parse(opts.BaseURL)
	if err != nil {
		return nil, fmt.Errorf("infisical backend: parse base_url: %w", err)
	}

	return &InfisicalBackend{
		opts:       opts,
		httpClient: httpClient,
		host:       u.Host,
	}, nil
}

// Name implements backend.Backend.
func (b *InfisicalBackend) Name() string { return "infisical" }

// Capabilities implements backend.Backend.
func (b *InfisicalBackend) Capabilities() []backend.Capability {
	return []backend.Capability{
		backend.CapList,
		backend.CapNetworkedFetch,
	}
}

// ID returns a stable unique identifier for this backend instance.
func (b *InfisicalBackend) ID() string {
	return fmt.Sprintf("infisical:%s/%s", b.host, b.opts.WorkspaceID)
}

// login performs Universal Auth and caches the access token.
func (b *InfisicalBackend) login(ctx context.Context) error {
	payload := map[string]string{
		"clientId":     b.opts.ClientID,
		"clientSecret": b.opts.ClientSecret,
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("infisical login: marshal: %w", err)
	}

	endpoint := b.opts.BaseURL + "/api/v1/auth/universal-auth/login"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("infisical login: create request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := b.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("infisical login: %w", err)
	}
	defer resp.Body.Close() //nolint:errcheck

	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("infisical login: HTTP %d", resp.StatusCode)
	}

	raw, err := backend.ReadLimited(resp.Body)
	if err != nil {
		return fmt.Errorf("infisical login: read response: %w", err)
	}

	defer wipe(raw)
	var result struct {
		AccessToken json.RawMessage `json:"accessToken"`
	}
	if err := json.Unmarshal(raw, &result); err != nil {
		return fmt.Errorf("infisical login: decode response: %w", err)
	}
	// A token is plain text in quotes; one with escapes is not a token we can hold as raw bytes.
	tok := result.AccessToken
	if len(tok) < 3 || tok[0] != '"' || tok[len(tok)-1] != '"' || bytes.IndexByte(tok, '\\') >= 0 {
		return fmt.Errorf("infisical login: no access token in response")
	}
	fresh := append([]byte(nil), tok[1:len(tok)-1]...)

	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed {
		return ErrClosed
	}
	wipe(b.accessToken)
	b.accessToken = fresh
	return nil
}

func wipe(p []byte) {
	for i := range p {
		p[i] = 0
	}
}

// dropToken wipes the cached access token.
func (b *InfisicalBackend) dropToken() {
	b.mu.Lock()
	wipe(b.accessToken)
	b.accessToken = nil
	b.mu.Unlock()
}

// ensureToken logs in when no token is cached.
func (b *InfisicalBackend) ensureToken(ctx context.Context) error {
	b.mu.Lock()
	has, closed := len(b.accessToken) > 0, b.closed
	b.mu.Unlock()
	if closed {
		return ErrClosed
	}
	if has {
		return nil
	}
	return b.login(ctx)
}

// authorize sets the Authorization header from the cached bytes. The header
// string is a request-scoped copy.
func (b *InfisicalBackend) authorize(req *http.Request) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed || len(b.accessToken) == 0 {
		return ErrClosed
	}
	req.Header.Set("Authorization", "Bearer "+string(b.accessToken))
	return nil
}

// doRequest performs an authenticated HTTP request, refreshing the token on 401.
func (b *InfisicalBackend) doRequest(ctx context.Context, method, endpoint string, body []byte) (*http.Response, error) {
	if err := b.ensureToken(ctx); err != nil {
		return nil, err
	}
	resp, err := b.send(ctx, method, endpoint, body)
	if err != nil || resp.StatusCode != http.StatusUnauthorized {
		return resp, err
	}

	resp.Body.Close() //nolint:errcheck
	b.dropToken()
	if err := b.login(ctx); err != nil {
		return nil, fmt.Errorf("token refresh: %w", err)
	}
	return b.send(ctx, method, endpoint, body)
}

func (b *InfisicalBackend) send(ctx context.Context, method, endpoint string, body []byte) (*http.Response, error) {
	var reqBody io.Reader
	if body != nil {
		reqBody = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, endpoint, reqBody)
	if err != nil {
		return nil, fmt.Errorf("create request: %w", err)
	}
	if err := b.authorize(req); err != nil {
		return nil, err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	return b.httpClient.Do(req)
}

// Get retrieves a secret from Infisical.
// GET /api/v3/secrets/raw/<name>?workspaceId=<w>&environment=<e>&secretPath=<p>
func (b *InfisicalBackend) Get(ctx context.Context, name string) ([]byte, backend.Meta, error) {
	endpoint := fmt.Sprintf("%s/api/v3/secrets/raw/%s?workspaceId=%s&environment=%s&secretPath=%s",
		b.opts.BaseURL,
		url.PathEscape(name),
		url.QueryEscape(b.opts.WorkspaceID),
		url.QueryEscape(b.opts.Environment),
		url.QueryEscape(b.opts.SecretPath),
	)

	resp, err := b.doRequest(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, backend.Meta{}, fmt.Errorf("infisical Get %q: %w", name, err)
	}
	defer resp.Body.Close() //nolint:errcheck

	if resp.StatusCode == http.StatusNotFound {
		return nil, backend.Meta{}, fmt.Errorf("%w: %s", backend.ErrNotFound, name)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, backend.Meta{}, fmt.Errorf("infisical Get %q: %w", name, statusErr(resp.StatusCode))
	}

	raw, err := backend.ReadLimited(resp.Body)
	if err != nil {
		return nil, backend.Meta{}, fmt.Errorf("infisical Get %q: read response: %w", name, err)
	}

	var result struct {
		Secret struct {
			SecretValue string `json:"secretValue"`
		} `json:"secret"`
	}
	if err := json.Unmarshal(raw, &result); err != nil {
		return nil, backend.Meta{}, fmt.Errorf("infisical Get %q: decode response: %w", name, err)
	}

	m := backend.Meta{
		Path:    name,
		Backend: "infisical",
		Version: 1,
	}
	return []byte(result.Secret.SecretValue), m, nil
}

// Set creates or updates a secret in Infisical: it PATCHes the existing secret
// and creates it with a POST when Infisical reports it missing.
// PATCH|POST /api/v3/secrets/raw/<name>
func (b *InfisicalBackend) Set(ctx context.Context, name string, value []byte, _ backend.Meta) error {
	payload := map[string]string{
		"workspaceId": b.opts.WorkspaceID,
		"environment": b.opts.Environment,
		"secretPath":  b.opts.SecretPath,
		"secretValue": string(value),
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("infisical Set %q: marshal: %w", name, err)
	}

	endpoint := fmt.Sprintf("%s/api/v3/secrets/raw/%s",
		b.opts.BaseURL, url.PathEscape(name))

	status, err := b.write(ctx, http.MethodPatch, endpoint, body)
	if err == nil && status == http.StatusNotFound {
		status, err = b.write(ctx, http.MethodPost, endpoint, body)
	}
	if err != nil {
		return fmt.Errorf("infisical Set %q: %w", name, err)
	}
	if status != http.StatusOK && status != http.StatusCreated {
		return fmt.Errorf("infisical Set %q: %w", name, statusErr(status))
	}
	return nil
}

// write sends one authenticated write and returns the status.
func (b *InfisicalBackend) write(ctx context.Context, method, endpoint string, body []byte) (int, error) {
	resp, err := b.doRequest(ctx, method, endpoint, body)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close() //nolint:errcheck
	return resp.StatusCode, nil
}

// Delete removes a secret from Infisical.
// DELETE /api/v3/secrets/raw/<name>
func (b *InfisicalBackend) Delete(ctx context.Context, name string) error {
	payload := map[string]string{
		"workspaceId": b.opts.WorkspaceID,
		"environment": b.opts.Environment,
		"secretPath":  b.opts.SecretPath,
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("infisical Delete %q: marshal: %w", name, err)
	}

	endpoint := fmt.Sprintf("%s/api/v3/secrets/raw/%s",
		b.opts.BaseURL, url.PathEscape(name))

	resp, err := b.doRequest(ctx, http.MethodDelete, endpoint, body)
	if err != nil {
		return fmt.Errorf("infisical Delete %q: %w", name, err)
	}
	defer resp.Body.Close() //nolint:errcheck

	if resp.StatusCode == http.StatusNotFound {
		return fmt.Errorf("%w: %s", backend.ErrNotFound, name)
	}
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusNoContent {
		return fmt.Errorf("infisical Delete %q: %w", name, statusErr(resp.StatusCode))
	}
	return nil
}

// List returns secret names from Infisical.
// GET /api/v3/secrets/raw?workspaceId=<w>&environment=<e>&secretPath=<p>
func (b *InfisicalBackend) List(ctx context.Context, prefix string) ([]backend.Entry, error) {
	endpoint := fmt.Sprintf("%s/api/v3/secrets/raw?workspaceId=%s&environment=%s&secretPath=%s",
		b.opts.BaseURL,
		url.QueryEscape(b.opts.WorkspaceID),
		url.QueryEscape(b.opts.Environment),
		url.QueryEscape(b.opts.SecretPath),
	)

	resp, err := b.doRequest(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, fmt.Errorf("infisical List: %w", err)
	}
	defer resp.Body.Close() //nolint:errcheck

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("infisical List: %w", statusErr(resp.StatusCode))
	}

	raw, err := backend.ReadLimited(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("infisical List: read response: %w", err)
	}

	var result struct {
		Secrets []struct {
			SecretKey string `json:"secretKey"`
		} `json:"secrets"`
	}
	if err := json.Unmarshal(raw, &result); err != nil {
		return nil, fmt.Errorf("infisical List: decode response: %w", err)
	}

	var entries []backend.Entry
	for _, s := range result.Secrets {
		if prefix != "" && !strings.HasPrefix(s.SecretKey, prefix) {
			continue
		}
		entries = append(entries, backend.Entry{
			Meta: backend.Meta{
				Path:    s.SecretKey,
				Backend: "infisical",
				Version: 1,
			},
			Exists: true,
		})
	}
	return entries, nil
}

// GetMeta is not supported by this backend.
func (b *InfisicalBackend) GetMeta(_ context.Context, _ string) (vmeta.Meta, error) {
	return vmeta.Meta{}, backend.ErrNotSupported
}

// SetMeta is not supported by this backend.
func (b *InfisicalBackend) SetMeta(_ context.Context, _ string, _ vmeta.Meta) error {
	return backend.ErrNotSupported
}

// ListMeta is not supported by this backend.
func (b *InfisicalBackend) ListMeta(_ context.Context, _ string) ([]vmeta.Meta, error) {
	return nil, backend.ErrNotSupported
}

// GetVersioned is not supported by this backend.
func (b *InfisicalBackend) GetVersioned(_ context.Context, _ string, _ int) ([]byte, error) {
	return nil, backend.ErrNotSupported
}

// SetVersioned is not supported by this backend.
func (b *InfisicalBackend) SetVersioned(_ context.Context, _ string, _ int, _ []byte) error {
	return backend.ErrNotSupported
}

// DeleteVersioned is not supported by this backend.
func (b *InfisicalBackend) DeleteVersioned(_ context.Context, _ string, _ int) error {
	return backend.ErrNotSupported
}

// Close wipes the cached access token. Later calls fail with ErrClosed.
func (b *InfisicalBackend) Close() error {
	b.mu.Lock()
	b.closed = true
	wipe(b.accessToken)
	b.accessToken = nil
	b.mu.Unlock()
	return nil
}
