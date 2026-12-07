package gcpsm_test

import (
	"context"
	"os"
	"testing"

	"github.com/keylatch/keylatch/internal/backend"
	"github.com/keylatch/keylatch/internal/backend/gcpsm"
	"github.com/keylatch/keylatch/internal/backendtest"
)

// TestLiveCompliance runs against a throwaway GCP project with a
// service-account key that holds Secret Manager Admin on that project only:
//
//	KEYLATCH_E2E_GCP_SM_PROJECT=my-test-project \
//	KEYLATCH_E2E_GCP_SM_CREDENTIALS_FILE=/path/to/key.json go test ./internal/backend/gcpsm -run Live
//
// Only KEYLATCH_E2E_* variables are read, so it cannot pick up a developer's
// own gcloud login. With KEYLATCH_E2E_GCP_SM_REQUIRED=1 a missing setting
// fails the run instead of skipping it.
func TestLiveCompliance(t *testing.T) {
	backendtest.RunLiveCompliance(t, backendtest.LiveConfig{
		ID:  "gcp-sm",
		Env: []string{"KEYLATCH_E2E_GCP_SM_PROJECT", "KEYLATCH_E2E_GCP_SM_CREDENTIALS_FILE"},
		// Secret IDs allow letters, digits, '-' and '_' only.
		Sep: "-",
		Open: func(t *testing.T) backend.Backend {
			b, err := gcpsm.Open(context.Background(), gcpsm.Options{
				ProjectID:       os.Getenv("KEYLATCH_E2E_GCP_SM_PROJECT"),
				CredentialsFile: os.Getenv("KEYLATCH_E2E_GCP_SM_CREDENTIALS_FILE"),
			})
			if err != nil {
				t.Fatal(err)
			}
			return b
		},
	})
}
