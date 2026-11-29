package doppler_test

import (
	"os"
	"testing"

	"github.com/keylatch/keylatch/internal/backend"
	"github.com/keylatch/keylatch/internal/backend/doppler"
	"github.com/keylatch/keylatch/internal/backendtest"
)

// The live suite also runs against the fake, so the fake and the suite agree
// on the contract the nightly job checks against the real service.
func TestLiveSuiteAgainstFake(t *testing.T) {
	srv := newDopplerTestServer(map[string]string{})
	defer srv.Close()
	t.Setenv("KEYLATCH_E2E_DOPPLERFAKE_ADDR", srv.URL)
	backendtest.RunLiveCompliance(t, backendtest.LiveConfig{
		ID:    "dopplerfake",
		Env:   []string{"KEYLATCH_E2E_DOPPLERFAKE_ADDR"},
		Sep:   "_",
		Upper: true,
		Open: func(t *testing.T) backend.Backend {
			b, err := doppler.Open(doppler.Options{Token: "dp.st.test", Project: "p", Config: "c", BaseURL: srv.URL, HTTPClient: srv.Client()})
			if err != nil {
				t.Fatal(err)
			}
			return b
		},
	})
}

// TestLiveCompliance runs against a throwaway Doppler project and config with a
// service token that can read and write that one config:
//
//	KEYLATCH_E2E_DOPPLER_TOKEN=dp.st... KEYLATCH_E2E_DOPPLER_PROJECT=p \
//	KEYLATCH_E2E_DOPPLER_CONFIG=dev go test ./internal/backend/doppler -run Live
//
// Only KEYLATCH_E2E_* variables are read. With KEYLATCH_E2E_DOPPLER_REQUIRED=1
// a missing setting fails the run instead of skipping it.
func TestLiveCompliance(t *testing.T) {
	backendtest.RunLiveCompliance(t, backendtest.LiveConfig{
		ID:    "doppler",
		Env:   []string{"KEYLATCH_E2E_DOPPLER_TOKEN", "KEYLATCH_E2E_DOPPLER_PROJECT", "KEYLATCH_E2E_DOPPLER_CONFIG"},
		Sep:   "_",
		Upper: true,
		Open: func(t *testing.T) backend.Backend {
			b, err := doppler.Open(doppler.Options{
				Token:   os.Getenv("KEYLATCH_E2E_DOPPLER_TOKEN"),
				Project: os.Getenv("KEYLATCH_E2E_DOPPLER_PROJECT"),
				Config:  os.Getenv("KEYLATCH_E2E_DOPPLER_CONFIG"),
			})
			if err != nil {
				t.Fatal(err)
			}
			return b
		},
	})
}
