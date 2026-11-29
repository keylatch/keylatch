// Package azurekv implements the Backend interface using Azure Key Vault.
//
// Security invariants:
//   - Never log plaintext secret values; use HMAC of path for audit.
package azurekv

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore"
	azruntime "github.com/Azure/azure-sdk-for-go/sdk/azcore/runtime"
	"github.com/Azure/azure-sdk-for-go/sdk/azidentity"
	"github.com/Azure/azure-sdk-for-go/sdk/security/keyvault/azsecrets"

	"github.com/keylatch/keylatch/internal/backend"
	vmeta "github.com/keylatch/keylatch/internal/vault/meta"
)

// compile-time interface check.
var _ backend.Backend = (*AzureKeyVaultBackend)(nil)

// AzureSecretsClient is the interface satisfied by the Azure SDK client and by test mocks.
type AzureSecretsClient interface {
	GetSecret(ctx context.Context, name string, version string, options *azsecrets.GetSecretOptions) (azsecrets.GetSecretResponse, error)
	SetSecret(ctx context.Context, name string, parameters azsecrets.SetSecretParameters, options *azsecrets.SetSecretOptions) (azsecrets.SetSecretResponse, error)
	DeleteSecret(ctx context.Context, name string, options *azsecrets.DeleteSecretOptions) (azsecrets.DeleteSecretResponse, error)
	RecoverDeletedSecret(ctx context.Context, name string, options *azsecrets.RecoverDeletedSecretOptions) (azsecrets.RecoverDeletedSecretResponse, error)
	NewListSecretPropertiesPager(options *azsecrets.ListSecretPropertiesOptions) AzurePager
}

// AzurePager abstracts the Azure SDK pager.
type AzurePager interface {
	HasPage() bool
	NextPage(ctx context.Context) (azsecrets.ListSecretPropertiesResponse, error)
}

// Options configures an AzureKeyVaultBackend.
type Options struct {
	VaultURL     string
	TenantID     string
	ClientID     string
	ClientSecret string

	// Client allows injecting a mock client for tests.
	Client AzureSecretsClient
	// Ambient lets DefaultAzureCredential (managed identity, workload
	// identity, the Azure CLI) be used when no client secret is set.
	// Without it and without a client secret Open refuses.
	Ambient bool
}

// AzureKeyVaultBackend implements backend.Backend using Azure Key Vault.
type AzureKeyVaultBackend struct {
	vaultName string
	client    AzureSecretsClient

	// pollEvery and pollTimeout bound the wait for a recovered secret; tests shorten them.
	pollEvery, pollTimeout time.Duration
}

// sdkClientWrapper wraps the Azure SDK client to satisfy AzureSecretsClient.
type sdkClientWrapper struct {
	inner *azsecrets.Client
}

func (w *sdkClientWrapper) GetSecret(ctx context.Context, name string, version string, options *azsecrets.GetSecretOptions) (azsecrets.GetSecretResponse, error) {
	return w.inner.GetSecret(ctx, name, version, options)
}

func (w *sdkClientWrapper) SetSecret(ctx context.Context, name string, parameters azsecrets.SetSecretParameters, options *azsecrets.SetSecretOptions) (azsecrets.SetSecretResponse, error) {
	return w.inner.SetSecret(ctx, name, parameters, options)
}

func (w *sdkClientWrapper) DeleteSecret(ctx context.Context, name string, options *azsecrets.DeleteSecretOptions) (azsecrets.DeleteSecretResponse, error) {
	return w.inner.DeleteSecret(ctx, name, options)
}

func (w *sdkClientWrapper) RecoverDeletedSecret(ctx context.Context, name string, options *azsecrets.RecoverDeletedSecretOptions) (azsecrets.RecoverDeletedSecretResponse, error) {
	return w.inner.RecoverDeletedSecret(ctx, name, options)
}

func (w *sdkClientWrapper) NewListSecretPropertiesPager(options *azsecrets.ListSecretPropertiesOptions) AzurePager {
	return &sdkPagerWrapper{inner: w.inner.NewListSecretPropertiesPager(options)}
}

// sdkPagerWrapper wraps the Azure SDK concrete pager type.
type sdkPagerWrapper struct {
	inner *azruntime.Pager[azsecrets.ListSecretPropertiesResponse]
}

func (p *sdkPagerWrapper) HasPage() bool {
	return p.inner.More()
}

func (p *sdkPagerWrapper) NextPage(ctx context.Context) (azsecrets.ListSecretPropertiesResponse, error) {
	return p.inner.NextPage(ctx)
}

// ErrNoCredentials means neither a client secret nor ambient credentials
// were configured.
var ErrNoCredentials = errors.New("azure-kv backend: no credentials: set tenant_id and client_id and store the client secret with 'keylatch backend login azure-kv', or set backends.azurekv.ambient_credentials to true to use managed identity")

const (
	defaultPollEvery   = 500 * time.Millisecond
	defaultPollTimeout = 90 * time.Second
)

// ErrInvalidName means the secret name is not one Key Vault accepts: 1 to 127
// letters, digits or '-'.
var ErrInvalidName = errors.New("azure-kv: invalid secret name (use 1-127 letters, digits or '-')")

var validName = regexp.MustCompile(`^[0-9a-zA-Z-]{1,127}$`)

func checkName(name string) error {
	if !validName.MatchString(name) {
		return fmt.Errorf("%w: %q", ErrInvalidName, name)
	}
	return nil
}

// Open creates and configures an AzureKeyVaultBackend.
func Open(opts Options) (*AzureKeyVaultBackend, error) {
	if opts.VaultURL == "" {
		return nil, fmt.Errorf("azure-kv backend: vault_url is required")
	}

	vaultName := extractVaultName(opts.VaultURL)

	if opts.Client != nil {
		return &AzureKeyVaultBackend{
			vaultName:   vaultName,
			client:      opts.Client,
			pollEvery:   defaultPollEvery,
			pollTimeout: defaultPollTimeout,
		}, nil
	}

	if err := backend.CheckEndpoint(opts.VaultURL); err != nil {
		return nil, fmt.Errorf("azure-kv backend: vault_url: %w", err)
	}
	static := opts.TenantID != "" && opts.ClientID != "" && opts.ClientSecret != ""
	if !static && !opts.Ambient {
		return nil, ErrNoCredentials
	}

	var cred azcore.TokenCredential
	var err error

	if static {
		cred, err = azidentity.NewClientSecretCredential(opts.TenantID, opts.ClientID, opts.ClientSecret, nil)
	} else {
		cred, err = azidentity.NewDefaultAzureCredential(nil)
	}
	if err != nil {
		return nil, fmt.Errorf("azure-kv backend: create credential: %w", err)
	}

	inner, err := azsecrets.NewClient(opts.VaultURL, cred, nil)
	if err != nil {
		return nil, fmt.Errorf("azure-kv backend: create client: %w", err)
	}

	return &AzureKeyVaultBackend{
		vaultName:   vaultName,
		client:      &sdkClientWrapper{inner: inner},
		pollEvery:   defaultPollEvery,
		pollTimeout: defaultPollTimeout,
	}, nil
}

// Name implements backend.Backend.
func (b *AzureKeyVaultBackend) Name() string { return "azure-kv" }

// Capabilities implements backend.Backend.
func (b *AzureKeyVaultBackend) Capabilities() []backend.Capability {
	return []backend.Capability{
		backend.CapList,
		backend.CapNetworkedFetch,
	}
}

// ID returns a stable unique identifier for this backend instance.
func (b *AzureKeyVaultBackend) ID() string {
	return fmt.Sprintf("azure-kv:%s", b.vaultName)
}

// Get retrieves the latest version of a secret from Azure Key Vault.
func (b *AzureKeyVaultBackend) Get(ctx context.Context, name string) ([]byte, backend.Meta, error) {
	if err := checkName(name); err != nil {
		return nil, backend.Meta{}, err
	}
	resp, err := b.client.GetSecret(ctx, name, "", nil)
	if err != nil {
		if isAzureNotFound(err) {
			return nil, backend.Meta{}, fmt.Errorf("%w: %s", backend.ErrNotFound, name)
		}
		return nil, backend.Meta{}, fmt.Errorf("azure-kv Get %q: %w", name, err)
	}

	if resp.Value == nil {
		return nil, backend.Meta{}, fmt.Errorf("%w: %s (nil value)", backend.ErrNotFound, name)
	}

	m := backend.Meta{
		Path:    name,
		Backend: "azure-kv",
		Version: 1,
	}
	return []byte(*resp.Value), m, nil
}

// Set creates or updates a secret in Azure Key Vault, as a new version.
// A secret that was deleted is still held by the vault's soft-delete and its
// name cannot be reused until it is recovered or purged, so Set recovers it
// first and writes the new value on top; the old versions come back with it.
func (b *AzureKeyVaultBackend) Set(ctx context.Context, name string, value []byte, _ backend.Meta) error {
	if err := checkName(name); err != nil {
		return err
	}
	strVal := string(value)
	params := azsecrets.SetSecretParameters{Value: &strVal}
	_, err := b.client.SetSecret(ctx, name, params, nil)
	if !isStatus(err, http.StatusConflict) {
		if err != nil {
			return fmt.Errorf("azure-kv Set %q: %w", name, err)
		}
		return nil
	}

	recovered, rerr := b.recover(ctx, name)
	if !recovered {
		if rerr != nil {
			return fmt.Errorf("azure-kv Set %q: recover deleted secret: %w", name, rerr)
		}
		return fmt.Errorf("azure-kv Set %q: %w", name, err)
	}
	if rerr == nil {
		_, rerr = b.client.SetSecret(ctx, name, params, nil)
	}
	if rerr != nil {
		return fmt.Errorf("azure-kv Set %q: the deleted secret was recovered with its old value restored, but the new value was not written: %w", name, rerr)
	}
	return nil
}

// recover restores a soft-deleted secret and waits until it can be written.
// recovered is false when no deleted secret by that name could be recovered;
// when it is true and err is not nil, the old value is back but not yet usable.
// The vault finishes recovery asynchronously, so it polls.
func (b *AzureKeyVaultBackend) recover(ctx context.Context, name string) (recovered bool, err error) {
	if _, err := b.client.RecoverDeletedSecret(ctx, name, nil); err != nil {
		if isAzureNotFound(err) {
			return false, nil
		}
		return false, err
	}
	ctx, cancel := context.WithTimeout(ctx, b.pollTimeout)
	defer cancel()
	for {
		_, err := b.client.GetSecret(ctx, name, "", nil)
		if err == nil {
			return true, nil
		}
		if !isAzureNotFound(err) {
			return true, err
		}
		select {
		case <-ctx.Done():
			return true, fmt.Errorf("recovery did not finish: %w", ctx.Err())
		case <-time.After(b.pollEvery):
		}
	}
}

// Delete removes a secret from Azure Key Vault. The vault keeps it in
// soft-delete until its retention ends; Set on the same name recovers it.
func (b *AzureKeyVaultBackend) Delete(ctx context.Context, name string) error {
	if err := checkName(name); err != nil {
		return err
	}
	_, err := b.client.DeleteSecret(ctx, name, nil)
	if err != nil {
		if isAzureNotFound(err) {
			return fmt.Errorf("%w: %s", backend.ErrNotFound, name)
		}
		return fmt.Errorf("azure-kv Delete %q: %w", name, err)
	}
	return nil
}

// List returns metadata-only entries (names) from Azure Key Vault.
func (b *AzureKeyVaultBackend) List(ctx context.Context, prefix string) ([]backend.Entry, error) {
	pager := b.client.NewListSecretPropertiesPager(nil)
	var entries []backend.Entry

	for pager.HasPage() {
		page, err := pager.NextPage(ctx)
		if err != nil {
			return nil, fmt.Errorf("azure-kv List: %w", err)
		}
		for _, props := range page.Value {
			if props == nil || props.ID == nil {
				continue
			}
			name := extractSecretNameFromID(string(*props.ID))
			if prefix != "" && !strings.HasPrefix(name, prefix) {
				continue
			}
			entries = append(entries, backend.Entry{
				Meta: backend.Meta{
					Path:    name,
					Backend: "azure-kv",
					Version: 1,
				},
				Exists: true,
			})
		}
	}
	return entries, nil
}

// GetMeta is not supported by this backend.
func (b *AzureKeyVaultBackend) GetMeta(_ context.Context, _ string) (vmeta.Meta, error) {
	return vmeta.Meta{}, backend.ErrNotSupported
}

// SetMeta is not supported by this backend.
func (b *AzureKeyVaultBackend) SetMeta(_ context.Context, _ string, _ vmeta.Meta) error {
	return backend.ErrNotSupported
}

// ListMeta is not supported by this backend.
func (b *AzureKeyVaultBackend) ListMeta(_ context.Context, _ string) ([]vmeta.Meta, error) {
	return nil, backend.ErrNotSupported
}

// GetVersioned is not supported by this backend.
func (b *AzureKeyVaultBackend) GetVersioned(_ context.Context, _ string, _ int) ([]byte, error) {
	return nil, backend.ErrNotSupported
}

// SetVersioned is not supported by this backend.
func (b *AzureKeyVaultBackend) SetVersioned(_ context.Context, _ string, _ int, _ []byte) error {
	return backend.ErrNotSupported
}

// DeleteVersioned is not supported by this backend.
func (b *AzureKeyVaultBackend) DeleteVersioned(_ context.Context, _ string, _ int) error {
	return backend.ErrNotSupported
}

// Close is a no-op for the azure-kv backend.
func (b *AzureKeyVaultBackend) Close() error { return nil }

// extractVaultName extracts the vault name from a vault URL like
// "https://myvault.vault.azure.net".
func extractVaultName(vaultURL string) string {
	u, err := url.Parse(vaultURL)
	if err != nil {
		return vaultURL
	}
	host := u.Hostname()
	parts := strings.SplitN(host, ".", 2)
	return parts[0]
}

// extractSecretNameFromID extracts the secret name from a full secret ID URL like
// "https://myvault.vault.azure.net/secrets/myname/version".
func extractSecretNameFromID(id string) string {
	// Parse as URL and extract the second path segment ("/secrets/<name>/...").
	u, err := url.Parse(id)
	if err != nil {
		return id
	}
	parts := strings.Split(strings.TrimPrefix(u.Path, "/"), "/")
	if len(parts) >= 2 && parts[0] == "secrets" {
		return parts[1]
	}
	return id
}

// isAzureNotFound reports whether the vault answered 404. Only the typed
// status counts: a message that merely mentions 404 does not, and 403 never does.
func isAzureNotFound(err error) bool { return isStatus(err, http.StatusNotFound) }

func isStatus(err error, code int) bool {
	var respErr *azcore.ResponseError
	return errors.As(err, &respErr) && respErr.StatusCode == code
}
