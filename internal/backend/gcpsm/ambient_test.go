package gcpsm_test

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/keylatch/keylatch/internal/backend/gcpsm"
)

// Application Default Credentials are read only when the operator opts in;
// otherwise a missing credentials file is refused before any client exists.
func TestOpen_RefusesAmbientCredentialsWithoutOptIn(t *testing.T) {
	_, err := gcpsm.Open(context.Background(), gcpsm.Options{ProjectID: "p"})
	require.ErrorIs(t, err, gcpsm.ErrNoCredentials)
}
