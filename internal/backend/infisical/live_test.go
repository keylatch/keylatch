package infisical_test

import (
	"os"
	"testing"

	"github.com/keylatch/keylatch/internal/backend"
	"github.com/keylatch/keylatch/internal/backend/infisical"
	"github.com/keylatch/keylatch/internal/backendtest"
)

// The live suite also runs against the fake, so the fake and the suite agree
// on the contract the live run checks against a real server.
func TestLiveSuiteAgainstFake(t *testing.T) {
	srv := newInfisicalTestServer(map[string]string{})
	defer srv.Close()
	t.Setenv("KEYLATCH_E2E_INFISICALFAKE_ADDR", srv.URL)
	backendtest.RunLiveCompliance(t, backendtest.LiveConfig{
		ID:    "infisicalfake",
		Env:   []string{"KEYLATCH_E2E_INFISICALFAKE_ADDR"},
		Sep:   "_",
		Upper: true,
		Open: func(t *testing.T) backend.Backend {
			b, err := infisical.Open(infisical.Options{
				BaseURL: srv.URL, ClientID: "cid", ClientSecret: "csecret",
				WorkspaceID: "ws", Environment: "dev",
			})
			if err != nil {
				t.Fatal(err)
			}
			return b
		},
	})
}

// TestLiveCompliance runs against a disposable self-hosted Infisical with a
// project and a Universal Auth machine identity that can read and write one
// environment:
//
//	KEYLATCH_E2E_INFISICAL_ADDR=http://127.0.0.1:8080 \
//	KEYLATCH_E2E_INFISICAL_CLIENT_ID=... KEYLATCH_E2E_INFISICAL_CLIENT_SECRET=... \
//	KEYLATCH_E2E_INFISICAL_PROJECT_ID=... KEYLATCH_E2E_INFISICAL_ENVIRONMENT=dev \
//	go test ./internal/backend/infisical -run Live
//
// Only KEYLATCH_E2E_* variables are read. With KEYLATCH_E2E_INFISICAL_REQUIRED=1
// a missing setting fails the run instead of skipping it.
func TestLiveCompliance(t *testing.T) {
	backendtest.RunLiveCompliance(t, backendtest.LiveConfig{
		ID: "infisical",
		Env: []string{
			"KEYLATCH_E2E_INFISICAL_ADDR", "KEYLATCH_E2E_INFISICAL_CLIENT_ID", "KEYLATCH_E2E_INFISICAL_CLIENT_SECRET",
			"KEYLATCH_E2E_INFISICAL_PROJECT_ID", "KEYLATCH_E2E_INFISICAL_ENVIRONMENT",
		},
		Sep:   "_",
		Upper: true,
		Open: func(t *testing.T) backend.Backend {
			b, err := infisical.Open(infisical.Options{
				BaseURL:      os.Getenv("KEYLATCH_E2E_INFISICAL_ADDR"),
				ClientID:     os.Getenv("KEYLATCH_E2E_INFISICAL_CLIENT_ID"),
				ClientSecret: os.Getenv("KEYLATCH_E2E_INFISICAL_CLIENT_SECRET"),
				WorkspaceID:  os.Getenv("KEYLATCH_E2E_INFISICAL_PROJECT_ID"),
				Environment:  os.Getenv("KEYLATCH_E2E_INFISICAL_ENVIRONMENT"),
			})
			if err != nil {
				t.Fatal(err)
			}
			return b
		},
	})
}
