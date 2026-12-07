package opconnect_test

import (
	"os"
	"testing"

	"github.com/keylatch/keylatch/internal/backend"
	"github.com/keylatch/keylatch/internal/backend/opconnect"
	"github.com/keylatch/keylatch/internal/backendtest"
)

// TestLiveCompliance runs against a throwaway 1Password vault served by a
// Connect server whose token can read and write that one vault:
//
//	KEYLATCH_E2E_OP_CONNECT_URL=https://connect.example KEYLATCH_E2E_OP_CONNECT_TOKEN=... \
//	KEYLATCH_E2E_OP_CONNECT_VAULT_ID=... go test ./internal/backend/opconnect -run Live
//
// Only KEYLATCH_E2E_* variables are read. With KEYLATCH_E2E_OP_CONNECT_REQUIRED=1
// a missing setting fails the run instead of skipping it.
func TestLiveCompliance(t *testing.T) { runLive(t, "") }

// TestLiveComplianceQuotedTitle runs the same suite with a quote and a
// backslash in every title, which the list filter must escape.
func TestLiveComplianceQuotedTitle(t *testing.T) { runLive(t, `q"uo\te/`) }

func runLive(t *testing.T, prefix string) {
	t.Helper()
	backendtest.RunLiveCompliance(t, backendtest.LiveConfig{
		ID:         "op-connect",
		PathPrefix: prefix,
		Env:        []string{"KEYLATCH_E2E_OP_CONNECT_URL", "KEYLATCH_E2E_OP_CONNECT_TOKEN", "KEYLATCH_E2E_OP_CONNECT_VAULT_ID"},
		Open: func(t *testing.T) backend.Backend {
			b, err := opconnect.Open(opconnect.Options{
				ConnectURL: os.Getenv("KEYLATCH_E2E_OP_CONNECT_URL"),
				Token:      os.Getenv("KEYLATCH_E2E_OP_CONNECT_TOKEN"),
				VaultID:    os.Getenv("KEYLATCH_E2E_OP_CONNECT_VAULT_ID"),
			})
			if err != nil {
				t.Fatal(err)
			}
			return b
		},
	})
}
