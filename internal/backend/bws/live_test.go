package bws

import (
	"os"
	"testing"

	"github.com/keylatch/keylatch/internal/backend"
	"github.com/keylatch/keylatch/internal/backendtest"
)

// The backend is read-only, so the live suite reads one secret that the
// throwaway project must already hold under this key and value.
const (
	liveFixtureKey   = "keylatch-live-fixture"
	liveFixtureValue = "keylatch-live-fixture-value"
)

// TestLiveCompliance runs the real bws CLI against a throwaway Secrets Manager
// project that holds the fixture secret above. The machine account needs read
// access to that project only:
//
//	KEYLATCH_E2E_BWS_ACCESS_TOKEN=0.... KEYLATCH_E2E_BWS_PROJECT_ID=<uuid> \
//	go test ./internal/backend/bws -run Live
//
// KEYLATCH_E2E_BWS_SERVER_URL selects a non-US region or a self-hosted server
// and KEYLATCH_E2E_BWS_BIN a bws binary outside PATH. Only KEYLATCH_E2E_*
// variables are read. With KEYLATCH_E2E_BWS_REQUIRED=1 a missing setting fails
// the run instead of skipping it.
func TestLiveCompliance(t *testing.T) {
	backendtest.RunLiveCompliance(t, backendtest.LiveConfig{
		ID:       "bws",
		Env:      []string{"KEYLATCH_E2E_BWS_ACCESS_TOKEN", "KEYLATCH_E2E_BWS_PROJECT_ID"},
		ReadOnly: true,
		Seeded:   map[string]string{liveFixtureKey: liveFixtureValue},
		Open: func(t *testing.T) backend.Backend {
			b, err := Open(Options{
				AccessToken: os.Getenv("KEYLATCH_E2E_BWS_ACCESS_TOKEN"),
				ProjectID:   os.Getenv("KEYLATCH_E2E_BWS_PROJECT_ID"),
				ServerURL:   os.Getenv("KEYLATCH_E2E_BWS_SERVER_URL"),
				Bin:         os.Getenv("KEYLATCH_E2E_BWS_BIN"),
			})
			if err != nil {
				t.Fatal(err)
			}
			return b
		},
	})
}
