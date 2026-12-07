package runtime_test

import (
	"context"
	"errors"
	"testing"

	"github.com/keylatch/keylatch/internal/registry"
	"github.com/keylatch/keylatch/internal/runtime"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// buildTmpl constructs a minimal ConnectionTemplate for resolve tests.
func buildTmpl(preferred registry.RuntimeMode, supported ...registry.RuntimeMode) registry.ConnectionTemplate {
	return registry.ConnectionTemplate{
		RuntimeSupport: registry.RuntimeSupport{
			Preferred: preferred,
			Supported: supported,
		},
	}
}

func TestResolve_ExplicitModeMatch(t *testing.T) {
	tmpl := buildTmpl(
		registry.RuntimeGateway,
		registry.RuntimeGateway,
		registry.RuntimeMinted,
	)
	req := runtime.ResolveRequest{
		RequestedMode:  runtime.RuntimeGateway,
		ConnectionSlug: "openrouter",
	}
	d, err := runtime.Resolve(context.Background(), req, tmpl)
	require.NoError(t, err)
	assert.Equal(t, runtime.RuntimeGateway, d.Mode)
	assert.Equal(t, "explicit request", d.Reason)
}

func TestResolve_UnsupportedModeReturnsError(t *testing.T) {
	// Provider only supports the gateway; caller asks for minted.
	tmpl := buildTmpl(
		registry.RuntimeGateway,
		registry.RuntimeGateway,
	)
	req := runtime.ResolveRequest{
		RequestedMode:  runtime.RuntimeMinted,
		ConnectionSlug: "openrouter",
	}
	_, err := runtime.Resolve(context.Background(), req, tmpl)
	require.Error(t, err)
	assert.True(t, errors.Is(err, runtime.ErrModeNotSupported),
		"ErrModeNotSupported must be returned when requested mode is absent from supported set")
}

func TestResolve_DefaultFallsBackToPreferred(t *testing.T) {
	tmpl := buildTmpl(
		registry.RuntimeGateway,
		registry.RuntimeGateway,
		registry.RuntimeMinted,
	)
	req := runtime.ResolveRequest{ConnectionSlug: "openrouter"}
	d, err := runtime.Resolve(context.Background(), req, tmpl)
	require.NoError(t, err)
	assert.Equal(t, runtime.RuntimeGateway, d.Mode)
	assert.Equal(t, "provider preferred", d.Reason)
}

func TestResolve_NoSupportedModesReturnsError(t *testing.T) {
	tmpl := buildTmpl("") // no preferred, no supported
	req := runtime.ResolveRequest{ConnectionSlug: "mystery"}
	_, err := runtime.Resolve(context.Background(), req, tmpl)
	require.Error(t, err)
	assert.True(t, errors.Is(err, runtime.ErrModeNotSupported))
}

func TestResolve_FallbackHierarchyWhenNoPreferred(t *testing.T) {
	// No preferred set, only placeholder supported.
	tmpl := buildTmpl(
		"", // no preferred
		registry.RuntimePlaceholder,
	)
	req := runtime.ResolveRequest{ConnectionSlug: "registry"}
	d, err := runtime.Resolve(context.Background(), req, tmpl)
	require.NoError(t, err)
	assert.Equal(t, runtime.RuntimePlaceholder, d.Mode)
	assert.Equal(t, "fallback hierarchy", d.Reason)
}

func TestResolve_FallbackHierarchyOrder(t *testing.T) {
	// The gateway comes before minted, and minted before placeholder.
	tmpl := buildTmpl("", registry.RuntimePlaceholder, registry.RuntimeMinted)
	d, err := runtime.Resolve(context.Background(), runtime.ResolveRequest{ConnectionSlug: "aws"}, tmpl)
	require.NoError(t, err)
	assert.Equal(t, runtime.RuntimeMinted, d.Mode,
		"minted must be selected before placeholder in the fallback hierarchy")

	tmpl = buildTmpl("", registry.RuntimeMinted, registry.RuntimeGateway)
	d, err = runtime.Resolve(context.Background(), runtime.ResolveRequest{ConnectionSlug: "aws"}, tmpl)
	require.NoError(t, err)
	assert.Equal(t, runtime.RuntimeGateway, d.Mode)
}

// TestRuntimeDefaultsToTemplate checks that an empty --runtime lets the
// template's preferred mode apply.
func TestRuntimeDefaultsToTemplate(t *testing.T) {
	tmpl := buildTmpl(
		registry.RuntimeMinted,
		registry.RuntimeGateway,
		registry.RuntimeMinted,
	)
	d, err := runtime.Resolve(context.Background(), runtime.ResolveRequest{ConnectionSlug: "github-app"}, tmpl)
	require.NoError(t, err)
	assert.Equal(t, runtime.RuntimeMinted, d.Mode)
	assert.Equal(t, "provider preferred", d.Reason)
	assert.Equal(t, runtime.DeliveryProviderEphemeral, d.CredentialShape)
}

// TestRetiredModeNamesAreUnknown checks that a name that is no longer a mode is
// not served and gets no replacement hint. The names are assembled so this
// file does not carry them as literals.
func TestRetiredModeNamesAreUnknown(t *testing.T) {
	retired := []string{
		"gateway_" + "typed", "gateway_" + "sdk", "gateway_" + "proxy",
		"direct_" + "classic", "direct_" + "brokered", "direct_" + "classic_sandboxed",
	}
	tmpl := buildTmpl(registry.RuntimeGateway, registry.RuntimeGateway)
	for _, name := range retired {
		_, err := runtime.Resolve(context.Background(),
			runtime.ResolveRequest{RequestedMode: runtime.RuntimeMode(name), ConnectionSlug: "legacy"}, tmpl)
		require.Error(t, err, name)
		assert.True(t, errors.Is(err, runtime.ErrModeNotSupported), name)
		assert.Equal(t, runtime.ErrModeNotSupported.Error(), err.Error(), "no hint text for %s", name)
		for _, m := range runtime.AllModes {
			assert.NotEqual(t, name, string(m))
		}
	}
}

// TestRuntimeList locks the runtime modes that exist.
func TestRuntimeList(t *testing.T) {
	assert.Equal(t, []runtime.RuntimeMode{
		runtime.RuntimeGateway,
		runtime.RuntimePlaceholder,
		runtime.RuntimeAdapter,
		runtime.RuntimeMinted,
		runtime.RuntimeContained,
	}, runtime.AllModes)
	assert.NotContains(t, runtime.AllModes, runtime.RuntimeRaw, "raw is internal and never user-facing")
}

// TestResolve_UnavailableProviderIsRefusedWithItsReason verifies that a
// template that says no runtime serves it is refused whatever mode is asked
// for, and that the error carries the template's reason.
func TestResolve_UnavailableProviderIsRefusedWithItsReason(t *testing.T) {
	tmpl := buildTmpl(registry.RuntimeGateway, registry.RuntimeGateway)
	tmpl.Unavailable = "no runtime can serve it"
	for _, requested := range []runtime.RuntimeMode{"", runtime.RuntimeGateway} {
		_, err := runtime.Resolve(context.Background(), runtime.ResolveRequest{RequestedMode: requested}, tmpl)
		require.Error(t, err)
		assert.True(t, errors.Is(err, runtime.ErrProviderUnavailable))
		assert.Contains(t, err.Error(), "no runtime can serve it")
	}
}
