package cli

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keylatch/keylatch/internal/providermint"
	"github.com/keylatch/keylatch/internal/runner"
)

func TestProviderCredentialServesMintedFieldsAndWipesOnClose(t *testing.T) {
	secret := &providermint.Secret{Fields: map[string][]byte{"token": []byte("minted-value")}}
	cred := &providerCredential{secret: secret}

	got, err := cred.Value(context.Background(), "token")
	require.NoError(t, err)
	assert.Equal(t, "minted-value", string(got))
	got[0] = 'X'
	again, err := cred.Value(context.Background(), "token")
	require.NoError(t, err)
	assert.Equal(t, "minted-value", string(again), "a caller gets a copy")

	_, err = cred.Value(context.Background(), "missing")
	assert.ErrorIs(t, err, runner.ErrMintedFieldAbsent)

	cred.Close()
	_, ok := secret.Value("token")
	assert.False(t, ok, "closing wipes the values")
}

func TestMetadataCredentialServesOnlyItsProvidersFields(t *testing.T) {
	for _, provider := range []string{"gcp", "azure"} {
		_, err := (&metadataCredential{provider: provider}).Value(context.Background(), "unknown")
		assert.ErrorIs(t, err, runner.ErrMintedFieldAbsent, provider)
	}
}
