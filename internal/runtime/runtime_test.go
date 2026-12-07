package runtime_test

import (
	"context"
	"strings"
	"testing"

	"github.com/keylatch/keylatch/internal/registry"
	"github.com/keylatch/keylatch/internal/runtime"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestAllModesCount(t *testing.T) {
	assert.Len(t, runtime.AllModes, 5, "AllModes must contain exactly the 5 user-facing runtime modes")
}

func TestAllModesUnique(t *testing.T) {
	seen := map[runtime.RuntimeMode]bool{}
	for _, m := range runtime.AllModes {
		assert.False(t, seen[m], "duplicate mode %q in AllModes", m)
		seen[m] = true
	}
}

func TestNoUnrestrictedMode(t *testing.T) {
	for _, m := range runtime.AllModes {
		assert.False(t,
			strings.Contains(string(m), "unrestricted"),
			"AllModes must not contain any unrestricted mode; found %q", m)
	}
}

// TestIsRawCredentialMode is the raw-credential session gate's raw-exposure boundary internal/cli's
// RequireVerifiedSession relies on to decide which `run` invocations need
// session corroboration. Only minted injects a raw provider secret into the
// child process; the gateway and placeholder modes only ever hand over a
// scoped keylatch session token or a placeholder.
func TestIsRawCredentialMode(t *testing.T) {
	cases := []struct {
		mode   runtime.RuntimeMode
		isRaw  bool
		reason string
	}{
		{runtime.RuntimeMinted, true, "minted injects a provider-ephemeral credential"},
		{runtime.RuntimeGateway, false, "gateway only ever hands over a keylatch session token"},
		{runtime.RuntimePlaceholder, false, "placeholder only ever hands over a placeholder"},
		{runtime.RuntimeAdapter, false, "adapter only ever hands over a session token"},
		{runtime.RuntimeMode("bogus"), false, "unknown modes have no registered driver, so no credential of any shape reaches the child"},
	}
	for _, tc := range cases {
		assert.Equal(t, tc.isRaw, runtime.IsRawCredentialMode(tc.mode), tc.reason)
	}
}

// TestIsRawCredentialMode_MatchesResolvedShape cross-checks IsRawCredentialMode
// against the CredentialShape Resolve() actually assigns, so the two
// classifications can never silently drift for the modes a template lists.
func TestIsRawCredentialMode_MatchesResolvedShape(t *testing.T) {
	tmpl := buildTmpl(
		registry.RuntimeGateway,
		registry.RuntimeGateway,
		registry.RuntimePlaceholder,
		registry.RuntimeAdapter,
		registry.RuntimeMinted,
	)
	for _, m := range []runtime.RuntimeMode{
		runtime.RuntimeGateway,
		runtime.RuntimePlaceholder,
		runtime.RuntimeAdapter,
		runtime.RuntimeMinted,
	} {
		dec, err := runtime.Resolve(context.Background(), runtime.ResolveRequest{RequestedMode: m}, tmpl)
		require.NoError(t, err)
		wantRaw := dec.CredentialShape == runtime.DeliveryProviderEphemeral
		assert.Equal(t, wantRaw, runtime.IsRawCredentialMode(m),
			"IsRawCredentialMode(%q) must match whether Resolve() assigns a provider credential shape", m)
	}
}
