package cli_test

import (
	"bytes"
	"testing"

	"github.com/keylatch/keylatch/internal/runner"
)

// TestCall_Non2xx verifies that Redact is applied after a non-2xx response.
// The behavior of printing non-2xx bodies is tested at the runner level.
// Here we verify Redact works on error body shapes.
func TestCall_Non2xx(t *testing.T) {
	t.Parallel()
	// Simulate a 401 body that might contain a leaked key.
	errorBody := []byte(`{"error":"invalid_auth","key":"sk-AbCdEfGhIjKlMnOpQrStUvWxYz"}`)
	redacted := runner.Redact(errorBody)
	if bytes.Contains(redacted, []byte("sk-AbCdEfGhIjKlMnOpQrStUvWxYz")) {
		t.Errorf("Redact must remove key from non-2xx error body: %s", redacted)
	}
}

// TestCall_RedactsKeyInResponse verifies that the Redact function (wired into the
// call dispatch path) removes credential-shaped strings from response bodies.
func TestCall_RedactsKeyInResponse(t *testing.T) {
	t.Parallel()

	input := []byte(`{"leaked":"sk-AbCdEfGhIjKlMnOpQrStUvWx"}`)
	redacted := runner.Redact(input)
	if bytes.Contains(redacted, []byte("sk-AbCdEfGhIjKlMnOpQrStUvWx")) {
		t.Errorf("Redact did not remove API key from response body: %s", redacted)
	}
	if !bytes.Contains(redacted, []byte("[REDACTED:openai-key]")) {
		t.Errorf("expected [REDACTED:openai-key] in redacted output: %s", redacted)
	}
}
