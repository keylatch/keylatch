package vault_test

import (
	"os"
	"testing"

	"github.com/keylatch/keylatch/internal/backend"
	"github.com/keylatch/keylatch/internal/backend/vault"
	"github.com/keylatch/keylatch/internal/backendtest"
)

// TestLiveCompliance runs the live suite against a disposable Vault dev
// server (see .github/workflows/backends-live.yml):
//
//	KEYLATCH_E2E_VAULT_ADDR=http://127.0.0.1:8200 KEYLATCH_E2E_VAULT_TOKEN=root go test ./internal/backend/vault -run Live
//
// It never reads VAULT_ADDR or VAULT_TOKEN, so it cannot touch a developer's
// own Vault by accident.
func TestLiveCompliance(t *testing.T) {
	for _, kv := range []struct {
		name  string
		mount string
		ver   int
	}{{"kv2", "secret", 2}, {"kv1", "kv1", 1}} {
		t.Run(kv.name, func(t *testing.T) {
			if kv.ver == 1 && os.Getenv("KEYLATCH_E2E_VAULT_KV1") == "" {
				t.Skip("set KEYLATCH_E2E_VAULT_KV1=1 once a KV v1 mount named kv1 exists")
			}
			backendtest.RunLiveCompliance(t, backendtest.LiveConfig{
				ID:  "vault",
				Env: []string{"KEYLATCH_E2E_VAULT_ADDR", "KEYLATCH_E2E_VAULT_TOKEN"},
				Open: func(t *testing.T) backend.Backend {
					b, err := vault.Open(vault.Options{
						Address:   os.Getenv("KEYLATCH_E2E_VAULT_ADDR"),
						Token:     os.Getenv("KEYLATCH_E2E_VAULT_TOKEN"),
						Mount:     kv.mount,
						KVVersion: kv.ver,
					})
					if err != nil {
						t.Fatal(err)
					}
					return b
				},
			})
		})
	}
}

// TestLiveAppRole logs in with AppRole and checks the token is revoked on Close.
func TestLiveAppRole(t *testing.T) {
	addr, role, secret := os.Getenv("KEYLATCH_E2E_VAULT_ADDR"), os.Getenv("KEYLATCH_E2E_VAULT_ROLE_ID"), os.Getenv("KEYLATCH_E2E_VAULT_SECRET_ID")
	if addr == "" || role == "" || secret == "" {
		if os.Getenv(backendtest.RequiredEnvName("vault")) == "1" && addr != "" {
			t.Fatal("KEYLATCH_E2E_VAULT_ROLE_ID and KEYLATCH_E2E_VAULT_SECRET_ID are required")
		}
		t.Skip("set KEYLATCH_E2E_VAULT_ROLE_ID and KEYLATCH_E2E_VAULT_SECRET_ID")
	}
	backendtest.RunLiveCompliance(t, backendtest.LiveConfig{
		ID:  "vault",
		Env: []string{"KEYLATCH_E2E_VAULT_ADDR"},
		Open: func(t *testing.T) backend.Backend {
			b, err := vault.Open(vault.Options{Address: addr, RoleID: role, SecretID: secret})
			if err != nil {
				t.Fatal(err)
			}
			return b
		},
	})
}
