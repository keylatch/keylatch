package cli_test

// keyring_passphrase_test.go
//
// Tests asserting that KEYLATCH_PASSPHRASE is not accepted by keyring init
// and that keyring init requires a TTY or stdin pipe.

import (
	"os"
	"testing"

	"github.com/stretchr/testify/require"
)

// stdinToDevNull replaces os.Stdin with /dev/null for the duration of the test.
// /dev/null is neither a TTY nor a named pipe, so readPassphrase must reject it.
// Returns a cleanup function registered via t.Cleanup automatically.
func stdinToDevNull(t *testing.T) {
	t.Helper()
	devNull, err := os.Open(os.DevNull)
	require.NoError(t, err, "open /dev/null for stdin redirect")
	origStdin := os.Stdin
	os.Stdin = devNull
	t.Cleanup(func() {
		os.Stdin = origStdin
		_ = devNull.Close()
	})
}
