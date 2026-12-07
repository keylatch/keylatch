package azurekv_test

import (
	"os"
	"testing"

	"github.com/keylatch/keylatch/internal/backend"
	"github.com/keylatch/keylatch/internal/backend/azurekv"
	"github.com/keylatch/keylatch/internal/backendtest"
)

// The live suite also runs against a soft-delete model, so the model and the
// suite agree on the contract the nightly job checks against a real vault.
func TestLiveSuiteAgainstSoftDeleteModel(t *testing.T) {
	c := &softDeleteClient{mockAzureClient: newMockAzureClient(nil), deleted: map[string]string{}}
	t.Setenv("KEYLATCH_E2E_AZUREFAKE_VAULT_URL", "https://v.vault.azure.net")
	backendtest.RunLiveCompliance(t, backendtest.LiveConfig{
		ID:  "azurefake",
		Env: []string{"KEYLATCH_E2E_AZUREFAKE_VAULT_URL"},
		Sep: "-",
		Open: func(t *testing.T) backend.Backend {
			b, err := azurekv.Open(azurekv.Options{VaultURL: "https://v.vault.azure.net", Client: c})
			if err != nil {
				t.Fatal(err)
			}
			return b
		},
	})
}

// TestLiveCompliance runs against a throwaway Key Vault with soft-delete on and
// a service principal that can get, set, list, delete and recover secrets:
//
//	KEYLATCH_E2E_AZURE_KV_VAULT_URL=https://<name>.vault.azure.net \
//	KEYLATCH_E2E_AZURE_KV_TENANT_ID=... KEYLATCH_E2E_AZURE_KV_CLIENT_ID=... \
//	KEYLATCH_E2E_AZURE_KV_CLIENT_SECRET=... go test ./internal/backend/azurekv -run Live
//
// Only KEYLATCH_E2E_* variables are read. With KEYLATCH_E2E_AZURE_KV_REQUIRED=1
// a missing setting fails the run instead of skipping it. Deleted test secrets
// stay in soft-delete until the vault's retention ends.
func TestLiveCompliance(t *testing.T) {
	backendtest.RunLiveCompliance(t, backendtest.LiveConfig{
		ID: "azure-kv",
		Env: []string{
			"KEYLATCH_E2E_AZURE_KV_VAULT_URL", "KEYLATCH_E2E_AZURE_KV_TENANT_ID",
			"KEYLATCH_E2E_AZURE_KV_CLIENT_ID", "KEYLATCH_E2E_AZURE_KV_CLIENT_SECRET",
		},
		Sep: "-",
		Open: func(t *testing.T) backend.Backend {
			b, err := azurekv.Open(azurekv.Options{
				VaultURL:     os.Getenv("KEYLATCH_E2E_AZURE_KV_VAULT_URL"),
				TenantID:     os.Getenv("KEYLATCH_E2E_AZURE_KV_TENANT_ID"),
				ClientID:     os.Getenv("KEYLATCH_E2E_AZURE_KV_CLIENT_ID"),
				ClientSecret: os.Getenv("KEYLATCH_E2E_AZURE_KV_CLIENT_SECRET"),
			})
			if err != nil {
				t.Fatal(err)
			}
			return b
		},
	})
}
