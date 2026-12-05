package gateway

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keylatch/keylatch/internal/gateway/route"
	"github.com/keylatch/keylatch/internal/gateway/token"
	"github.com/keylatch/keylatch/internal/registry"
)

// A provider template with no gateway actions and no host slots gets one
// synthesised route per capability, and every one of them forwards to the
// upstream path of the template's test endpoint. That is why dropbox and
// google_workspace are unavailable rather than served by the gateway: with the
// reason cleared, a stand-in upstream sees the same operation for every
// declared capability.
func TestSynthesisedRoutesSendEveryCapabilityToTheTestEndpoint(t *testing.T) {
	cases := map[string]struct {
		secretPath string
		endpoint   string
	}{
		"dropbox":          {"default/storage/dropbox/access_token", "/2/users/get_current_account"},
		"google_workspace": {"default/workspace/google_workspace/oauth_credentials", ""},
	}
	for provider, tc := range cases {
		t.Run(provider, func(t *testing.T) {
			tmpl, err := registry.Get(provider)
			require.NoError(t, err)
			require.NotEmpty(t, tmpl.Unavailable, "the shipped template says why no runtime serves it")
			require.Empty(t, tmpl.GatewayActions)
			require.Empty(t, tmpl.Slots)
			require.True(t, len(tmpl.Capabilities) > 1)

			// The template as the gateway would see it without the reason.
			probe := tmpl
			probe.Unavailable = ""
			probe.RuntimeSupport = registry.RuntimeSupport{Preferred: registry.RuntimeGateway, Supported: []registry.RuntimeMode{registry.RuntimeGateway}}

			// With the reason, the gateway mounts nothing for it.
			none, err := route.Compile([]registry.ConnectionTemplate{tmpl})
			require.NoError(t, err)
			_, mounted := none.Match(http.MethodPost, "/api/"+provider+"/"+strings.ReplaceAll(tmpl.Capabilities[0].Name, " ", "_"))
			assert.False(t, mounted, "an unavailable provider has no gateway route")

			h := scNewHarness(t, &scVault{values: map[string][]byte{tc.secretPath: []byte("stub-credential-0123456789")}})
			router, err := route.Compile([]registry.ConnectionTemplate{probe})
			require.NoError(t, err)
			h.srv.router = router

			var paths []string
			for _, c := range tmpl.Capabilities {
				jwtStr := h.mint(t, func(s *token.TokenSpec) { s.Capabilities = []string{provider + "." + c.Name} })
				before := len(h.upstream)
				req := httptest.NewRequest(http.MethodPost, "/api/"+provider+"/"+strings.ReplaceAll(c.Name, " ", "_"), strings.NewReader(`{}`))
				req.Header.Set("Authorization", "Bearer "+jwtStr)
				rr := h.do(t, req)
				require.Equal(t, http.StatusOK, rr.Code, "%s: %s", c.Name, rr.Body.String())
				require.Len(t, h.upstream, before+1)
				paths = append(paths, h.upstream[before].URL.Path)
			}
			for _, p := range paths[1:] {
				assert.Equal(t, paths[0], p, "every capability reaches the same upstream operation")
			}
			if tc.endpoint != "" {
				assert.Equal(t, tc.endpoint, paths[0], "the operation is the template's test endpoint, not the capability")
			}
		})
	}
}
