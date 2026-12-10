package proxy_test

import (
	"bytes"
	"log/slog"
	"testing"

	"github.com/stretchr/testify/assert"
)

// captureLog routes slog to a buffer for the test.
func captureLog(t *testing.T) *bytes.Buffer {
	t.Helper()
	var buf bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&buf, nil)))
	t.Cleanup(func() { slog.SetDefault(prev) })
	return &buf
}

func TestGitHubProxy_LogsWhyAGuestGot407(t *testing.T) {
	logs := captureLog(t)
	h, _, _ := twoOwners(t)

	for range 3 {
		h.as("nobody-secret-looking", "https://github.com/acme/widgets.git/info/refs")
	}
	out := logs.String()
	assert.Contains(t, out, "unknown_installation")
	assert.Contains(t, out, "configured_owners")
	assert.NotContains(t, out, "nobody-secret-looking", "the user name a guest sent is not logged")
	assert.NotContains(t, out, proxyToken)
	assert.Equal(t, 1, bytes.Count([]byte(out), []byte("unknown_installation\"")), "repeated refusals log once per interval")
}

func TestGitHubProxy_LogsAMissingInstallationChoice(t *testing.T) {
	logs := captureLog(t)
	h, _, _ := twoOwners(t)
	_, err := h.client("Bearer " + proxyToken).Get("https://github.com/acme/widgets.git/info/refs")
	assert.Error(t, err)
	assert.Contains(t, logs.String(), "installation_required")
}
