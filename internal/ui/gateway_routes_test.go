package ui_test

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/keylatch/keylatch/internal/connections"
	"github.com/keylatch/keylatch/internal/llmcontext"
	"github.com/keylatch/keylatch/internal/ui"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const gatewayMarker = "gateway-control-reached"

// markerControl answers every request it receives with gatewayMarker.
type markerControl struct{}

func (markerControl) BackendHandler() http.Handler { return marker() }
func (markerControl) GatewayHandler() http.Handler { return marker() }

func marker() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, gatewayMarker) })
}

func gatewayServer(t *testing.T, scope ui.UISessionScope, demo bool) (*ui.Server, *http.Cookie) {
	t.Helper()
	opts := defaultOpts(t)
	opts.Scope, opts.Demo = scope, demo
	opts.Gateway = func(llmcontext.Lookup, connections.Store) ui.GatewayControl { return markerControl{} }
	srv, err := ui.New(opts)
	require.NoError(t, err)
	return srv, bootstrapSession(t, srv)
}

func call(srv *ui.Server, session *http.Cookie, method, path string, csrf bool) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, strings.NewReader("{}"))
	req.AddCookie(session)
	if csrf {
		req.AddCookie(&http.Cookie{Name: "kl_csrf", Value: "synthetic-csrf"})
		req.Header.Set("X-CSRF-Token", "synthetic-csrf")
	}
	rec := httptest.NewRecorder()
	srv.TestServeHTTP(rec, req)
	return rec
}

func reached(rec *httptest.ResponseRecorder) bool {
	return strings.Contains(rec.Body.String(), gatewayMarker)
}

func TestGatewayRoutesFollowTheSessionScope(t *testing.T) {
	t.Parallel()
	cases := []struct {
		scope   ui.UISessionScope
		method  string
		path    string
		reached bool
	}{
		{ui.ScopeStatusOnly, http.MethodGet, "/api/backend", false},
		{ui.ScopeStatusOnly, http.MethodGet, "/api/gateway", false},
		{ui.ScopeSetup, http.MethodGet, "/api/backend", true},
		{ui.ScopeSetup, http.MethodPost, "/api/backend/check", true},
		{ui.ScopeSetup, http.MethodGet, "/api/gateway", false},
		{ui.ScopeSetup, http.MethodGet, "/api/gateway/tokens", false},
		{ui.ScopeAdmin, http.MethodGet, "/api/backend", true},
		{ui.ScopeAdmin, http.MethodGet, "/api/gateway", true},
		{ui.ScopeAdmin, http.MethodPost, "/api/gateway/start", true},
		{ui.ScopeAdmin, http.MethodGet, "/api/gateway/tokens", true},
		{ui.ScopeAdmin, http.MethodDelete, "/api/gateway/tokens/abc", true},
		{ui.ScopeAdmin, http.MethodPost, "/api/gateway/tokens", false},
		{ui.ScopeAdmin, http.MethodPost, "/api/gateway/tokens/", false},
		{ui.ScopeTokenMinting, http.MethodPost, "/api/gateway/tokens", true},
	}
	for _, tc := range cases {
		t.Run(fmt.Sprintf("%s %s %s", tc.scope, tc.method, tc.path), func(t *testing.T) {
			t.Parallel()
			srv, session := gatewayServer(t, tc.scope, false)
			rec := call(srv, session, tc.method, tc.path, true)
			assert.Equal(t, tc.reached, reached(rec), "status %d body %.60q", rec.Code, rec.Body.String())
			if !tc.reached && tc.scope != ui.ScopeStatusOnly {
				assert.Equal(t, http.StatusNotFound, rec.Code)
			}
		})
	}
}

func TestGatewayRoutesNeedASessionAndCSRFOnWrites(t *testing.T) {
	t.Parallel()
	srv, session := gatewayServer(t, ui.ScopeTokenMinting, false)
	for _, w := range []struct{ method, path string }{
		{http.MethodPut, "/api/backend"},
		{http.MethodPost, "/api/backend/check"},
		{http.MethodPost, "/api/gateway/start"},
		{http.MethodPost, "/api/gateway/stop"},
		{http.MethodPost, "/api/gateway/tokens"},
		{http.MethodDelete, "/api/gateway/tokens/abc"},
	} {
		rec := call(srv, session, w.method, w.path, false)
		assert.Equal(t, http.StatusForbidden, rec.Code, "%s %s without a CSRF token", w.method, w.path)
		assert.False(t, reached(rec))
	}

	req := httptest.NewRequest(http.MethodGet, "/api/gateway", nil)
	rec := httptest.NewRecorder()
	srv.TestServeHTTP(rec, req)
	assert.Equal(t, http.StatusUnauthorized, rec.Code, "no session cookie")
}

func TestDemoBuildMountsNoGatewayRoutes(t *testing.T) {
	t.Parallel()
	srv, session := gatewayServer(t, ui.ScopeTokenMinting, true)
	for _, path := range []string{"/api/backend", "/api/gateway", "/api/gateway/tokens"} {
		assert.False(t, reached(call(srv, session, http.MethodGet, path, true)), path)
	}
}

func TestNoGatewayHookMountsNothing(t *testing.T) {
	t.Parallel()
	opts := defaultOpts(t)
	opts.Scope = ui.ScopeTokenMinting
	srv, err := ui.New(opts)
	require.NoError(t, err)
	session := bootstrapSession(t, srv)
	assert.False(t, reached(call(srv, session, http.MethodGet, "/api/gateway", true)))
}
