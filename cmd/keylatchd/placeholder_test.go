package main

import (
	"context"
	"errors"
	"testing"

	"github.com/keylatch/keylatch/internal/config"
	"github.com/keylatch/keylatch/internal/control"
	"github.com/keylatch/keylatch/internal/mintsession"
	"github.com/keylatch/keylatch/internal/policy/mint"
	"github.com/keylatch/keylatch/internal/providermint"
	"github.com/keylatch/keylatch/internal/registry"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestMintFuncDispatchesOnProvider(t *testing.T) {
	require.NoError(t, registry.InitFromConfig(context.Background(), func(string) string { return "" }))
	policyErr := errors.New("no operator config")
	minter := mintsession.New(mintsession.Config{Policy: func() (config.Config, error) { return config.Config{}, policyErr }})

	for _, provider := range []string{providermint.ProviderGCP, providermint.ProviderAzure, providermint.ProviderOAuth} {
		t.Run(provider, func(t *testing.T) {
			opened := errors.New("opened by providermint")
			var gotProvider, gotConnection string
			var gotCaller mint.CallerKind
			open := func(_ context.Context, tmpl registry.ConnectionTemplate, connection string, caller mint.CallerKind) (*providermint.Session, error) {
				gotProvider, gotConnection, gotCaller = tmpl.Provider, connection, caller
				return nil, opened
			}
			cred, err := mintFunc(minter, open)(context.Background(), control.KindHuman, &control.RunRequest{Connection: provider})
			assert.Nil(t, cred)
			assert.ErrorIs(t, err, opened)
			assert.Equal(t, provider, gotProvider)
			assert.Equal(t, provider, gotConnection)
			assert.Equal(t, mint.CallerKind(control.KindHuman), gotCaller)
		})
	}

	t.Run("github-app stays with the mint session", func(t *testing.T) {
		open := func(context.Context, registry.ConnectionTemplate, string, mint.CallerKind) (*providermint.Session, error) {
			t.Fatal("providermint must not open a github-app session")
			return nil, nil
		}
		_, err := mintFunc(minter, open)(context.Background(), control.KindHuman, &control.RunRequest{Connection: "github-app"})
		assert.ErrorIs(t, err, mint.ErrDenied)
	})

	for _, connection := range []string{"aws", "hashicorp-vault", "openrouter", "no-such-connection"} {
		t.Run("refuses "+connection, func(t *testing.T) {
			open := func(context.Context, registry.ConnectionTemplate, string, mint.CallerKind) (*providermint.Session, error) {
				t.Fatal("providermint must not open this connection")
				return nil, nil
			}
			cred, err := mintFunc(minter, open)(context.Background(), control.KindHuman, &control.RunRequest{Connection: connection})
			assert.Nil(t, cred)
			require.ErrorIs(t, err, mintsession.ErrUsage)
			assert.Contains(t, err.Error(), "cannot be served through placeholders")
		})
	}
}
