package azurekv_test

import (
	"errors"
	"testing"

	"github.com/keylatch/keylatch/internal/backend"
	"github.com/keylatch/keylatch/internal/backend/azurekv"
)

func TestOpen_CredentialAndEndpointGates(t *testing.T) {
	if _, err := azurekv.Open(azurekv.Options{VaultURL: "https://v.vault.azure.net"}); !errors.Is(err, azurekv.ErrNoCredentials) {
		t.Errorf("no credentials: %v", err)
	}
	if _, err := azurekv.Open(azurekv.Options{VaultURL: "http://v.vault.azure.net", Ambient: true}); !errors.Is(err, backend.ErrInsecureEndpoint) {
		t.Errorf("plain http: %v", err)
	}
}
