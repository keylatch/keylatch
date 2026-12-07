package azurekv_test

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore"
	"github.com/Azure/azure-sdk-for-go/sdk/security/keyvault/azsecrets"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keylatch/keylatch/internal/backend"
	"github.com/keylatch/keylatch/internal/backend/azurekv"
)

// softDeleteClient models a vault with soft-delete: a deleted name cannot be
// written until it is recovered.
type softDeleteClient struct {
	*mockAzureClient
	deleted        map[string]string
	recovers       int
	getsAfterRecov int
}

func (c *softDeleteClient) SetSecret(ctx context.Context, name string, p azsecrets.SetSecretParameters, o *azsecrets.SetSecretOptions) (azsecrets.SetSecretResponse, error) {
	if _, ok := c.deleted[name]; ok {
		return azsecrets.SetSecretResponse{}, &azcore.ResponseError{StatusCode: 409, ErrorCode: "Conflict"}
	}
	return c.mockAzureClient.SetSecret(ctx, name, p, o)
}

func (c *softDeleteClient) DeleteSecret(ctx context.Context, name string, o *azsecrets.DeleteSecretOptions) (azsecrets.DeleteSecretResponse, error) {
	v, ok := c.secrets[name]
	if !ok {
		return azsecrets.DeleteSecretResponse{}, &azcore.ResponseError{StatusCode: 404}
	}
	c.deleted[name] = v
	return c.mockAzureClient.DeleteSecret(ctx, name, o)
}

func (c *softDeleteClient) RecoverDeletedSecret(_ context.Context, name string, _ *azsecrets.RecoverDeletedSecretOptions) (azsecrets.RecoverDeletedSecretResponse, error) {
	v, ok := c.deleted[name]
	if !ok {
		return azsecrets.RecoverDeletedSecretResponse{}, &azcore.ResponseError{StatusCode: 404}
	}
	delete(c.deleted, name)
	c.secrets[name] = v
	c.recovers++
	return azsecrets.RecoverDeletedSecretResponse{}, nil
}

func openSoftDelete(t *testing.T) (*azurekv.AzureKeyVaultBackend, *softDeleteClient) {
	t.Helper()
	c := &softDeleteClient{mockAzureClient: newMockAzureClient(nil), deleted: map[string]string{}}
	b, err := azurekv.Open(azurekv.Options{VaultURL: "https://v.vault.azure.net", Client: c})
	require.NoError(t, err)
	return b, c
}

func TestAzureSet_AfterDeleteRecoversTheSoftDeletedSecret(t *testing.T) {
	b, c := openSoftDelete(t)
	ctx := context.Background()

	require.NoError(t, b.Set(ctx, "app-key", []byte("one"), backend.Meta{}))
	require.NoError(t, b.Delete(ctx, "app-key"))
	_, _, err := b.Get(ctx, "app-key")
	require.ErrorIs(t, err, backend.ErrNotFound)

	require.NoError(t, b.Set(ctx, "app-key", []byte("two"), backend.Meta{}))
	got, _, err := b.Get(ctx, "app-key")
	require.NoError(t, err)
	assert.Equal(t, "two", string(got))
	assert.Equal(t, 1, c.recovers)
}

func TestAzureSet_ConflictWithNothingToRecoverIsReported(t *testing.T) {
	c := &conflictClient{mockAzureClient: newMockAzureClient(nil)}
	b, err := azurekv.Open(azurekv.Options{VaultURL: "https://v.vault.azure.net", Client: c})
	require.NoError(t, err)
	err = b.Set(context.Background(), "k", []byte("v"), backend.Meta{})
	require.Error(t, err)
	var re *azcore.ResponseError
	require.True(t, errors.As(err, &re))
	assert.Equal(t, 409, re.StatusCode)
}

type conflictClient struct{ *mockAzureClient }

func (c *conflictClient) SetSecret(context.Context, string, azsecrets.SetSecretParameters, *azsecrets.SetSecretOptions) (azsecrets.SetSecretResponse, error) {
	return azsecrets.SetSecretResponse{}, &azcore.ResponseError{StatusCode: 409}
}

func TestAzure_NamesAreValidatedBeforeAnyRequest(t *testing.T) {
	c := &countingClient{mockAzureClient: newMockAzureClient(nil)}
	b, err := azurekv.Open(azurekv.Options{VaultURL: "https://v.vault.azure.net", Client: c})
	require.NoError(t, err)
	ctx := context.Background()

	for _, name := range []string{"", "a/b", "a_b", "a b", "a.b", "../x", strings.Repeat("a", 128)} {
		_, _, err := b.Get(ctx, name)
		require.ErrorIs(t, err, azurekv.ErrInvalidName, "Get %q", name)
		require.ErrorIs(t, b.Set(ctx, name, []byte("v"), backend.Meta{}), azurekv.ErrInvalidName, "Set %q", name)
		require.ErrorIs(t, b.Delete(ctx, name), azurekv.ErrInvalidName, "Delete %q", name)
	}
	assert.Zero(t, c.calls)

	require.NoError(t, b.Set(ctx, strings.Repeat("a", 127), []byte("v"), backend.Meta{}))
	require.NoError(t, b.Set(ctx, "A-z-09", []byte("v"), backend.Meta{}))
}

type countingClient struct {
	*mockAzureClient
	calls int
}

func (c *countingClient) GetSecret(ctx context.Context, n, v string, o *azsecrets.GetSecretOptions) (azsecrets.GetSecretResponse, error) {
	c.calls++
	return c.mockAzureClient.GetSecret(ctx, n, v, o)
}

func (c *countingClient) SetSecret(ctx context.Context, n string, p azsecrets.SetSecretParameters, o *azsecrets.SetSecretOptions) (azsecrets.SetSecretResponse, error) {
	c.calls++
	return c.mockAzureClient.SetSecret(ctx, n, p, o)
}

func (c *countingClient) DeleteSecret(ctx context.Context, n string, o *azsecrets.DeleteSecretOptions) (azsecrets.DeleteSecretResponse, error) {
	c.calls++
	return c.mockAzureClient.DeleteSecret(ctx, n, o)
}

func TestAzure_ForbiddenIsNeverNotFound(t *testing.T) {
	b, err := azurekv.Open(azurekv.Options{VaultURL: "https://v.vault.azure.net", Client: &forbiddenClient{mockAzureClient: newMockAzureClient(nil)}})
	require.NoError(t, err)
	ctx := context.Background()
	_, _, err = b.Get(ctx, "k")
	require.Error(t, err)
	assert.NotErrorIs(t, err, backend.ErrNotFound)
	assert.NotErrorIs(t, b.Delete(ctx, "k"), backend.ErrNotFound)
}

type forbiddenClient struct{ *mockAzureClient }

func (c *forbiddenClient) GetSecret(context.Context, string, string, *azsecrets.GetSecretOptions) (azsecrets.GetSecretResponse, error) {
	return azsecrets.GetSecretResponse{}, &azcore.ResponseError{StatusCode: 403, ErrorCode: "Forbidden"}
}

func (c *forbiddenClient) DeleteSecret(context.Context, string, *azsecrets.DeleteSecretOptions) (azsecrets.DeleteSecretResponse, error) {
	return azsecrets.DeleteSecretResponse{}, &azcore.ResponseError{StatusCode: 403, ErrorCode: "Forbidden"}
}

// Ambient SDK variables never supply credentials: without a stored client
// secret and without the explicit ambient setting, Open refuses.
func TestAzureOpen_IgnoresAzureEnvironmentCredentials(t *testing.T) {
	t.Setenv("AZURE_TENANT_ID", "00000000-0000-0000-0000-000000000001")
	t.Setenv("AZURE_CLIENT_ID", "00000000-0000-0000-0000-000000000002")
	t.Setenv("AZURE_CLIENT_SECRET", "hostile-"+strings.Repeat("x", 12))
	t.Setenv("AZURE_FEDERATED_TOKEN_FILE", "/nonexistent")
	t.Setenv("AZURE_AUTHORITY_HOST", "https://attacker.invalid")
	_, err := azurekv.Open(azurekv.Options{VaultURL: "https://v.vault.azure.net"})
	require.ErrorIs(t, err, azurekv.ErrNoCredentials)
}
