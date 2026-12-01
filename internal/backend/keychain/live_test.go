package keychain_test

import (
	"testing"

	"github.com/keylatch/keylatch/internal/backend"
	"github.com/keylatch/keylatch/internal/backend/keychain"
	"github.com/keylatch/keylatch/internal/backendtest"
)

// TestLiveCompliance runs the live suite against this machine's OS keychain:
//
//	KEYLATCH_TEST_OS_KEYSTORE=1 go test ./internal/backend/keychain -run Live
//
// Every item it writes carries a random run ID and is deleted at the end.
func TestLiveCompliance(t *testing.T) {
	backendtest.RunLiveCompliance(t, backendtest.LiveConfig{
		ID:  "keychain",
		Env: []string{"KEYLATCH_TEST_OS_KEYSTORE"},
		Open: func(t *testing.T) backend.Backend {
			b, err := keychain.Open(keychain.Options{LegacyDBPath: t.TempDir() + "/none"})
			if err != nil {
				t.Fatal(err)
			}
			return b
		},
	})
}
