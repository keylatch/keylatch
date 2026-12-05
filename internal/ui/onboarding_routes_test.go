package ui_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/keylatch/keylatch/internal/onboarding"
	"github.com/keylatch/keylatch/internal/onboardsys"
	"github.com/keylatch/keylatch/internal/ui"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// stubSystem is a machine with nothing set up.
type stubSystem struct {
	vaultChosen string
	vaultErr    error
}

func (s *stubSystem) ConfiguredVault() string                             { return "" }
func (s *stubSystem) VaultStates(context.Context) []onboardsys.VaultState { return nil }
func (s *stubSystem) ChooseVault(_ context.Context, id string) error {
	s.vaultChosen = id
	return s.vaultErr
}
func (s *stubSystem) BrokerInstalled() bool               { return false }
func (s *stubSystem) BrokerPlatformError() error          { return nil }
func (s *stubSystem) InstallBroker(context.Context) error { return nil }
func (s *stubSystem) Agents() []onboardsys.Agent          { return nil }
func (s *stubSystem) AgentInstalled() bool                { return false }
func (s *stubSystem) InstallAgents(context.Context, []string, bool) ([]onboardsys.AgentResult, error) {
	return nil, nil
}
func (s *stubSystem) Try(context.Context, string) (onboardsys.TryResult, error) {
	return onboardsys.TryResult{OK: true}, nil
}
func (s *stubSystem) RunCheck(context.Context) (onboardsys.Check, error) {
	return onboardsys.Check{Healthy: true}, nil
}

func onboardingServer(t *testing.T, scope ui.UISessionScope, demo bool) (*ui.Server, *http.Cookie, *stubSystem) {
	t.Helper()
	sys := &stubSystem{}
	opts := defaultOpts(t)
	opts.Scope, opts.Demo, opts.Onboarding = scope, demo, sys
	srv, err := ui.New(opts)
	require.NoError(t, err)
	return srv, bootstrapSession(t, srv), sys
}

func TestOnboardingRoutesNeedASession(t *testing.T) {
	t.Parallel()
	srv, _, _ := onboardingServer(t, ui.ScopeSetup, false)
	for _, path := range []string{"/api/onboarding", "/api/onboarding/vault", "/api/onboarding/agents"} {
		rec := httptest.NewRecorder()
		srv.TestServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
		assert.Equal(t, http.StatusUnauthorized, rec.Code, path)
	}
}

func TestOnboardingWritesNeedCSRF(t *testing.T) {
	t.Parallel()
	srv, session, sys := onboardingServer(t, ui.ScopeSetup, false)
	for _, path := range []string{"/api/onboarding/vault", "/api/onboarding/broker", "/api/onboarding/agents", "/api/onboarding/check", "/api/onboarding/try", "/api/onboarding/connect"} {
		rec := call(srv, session, http.MethodPost, path, false)
		assert.Equal(t, http.StatusForbidden, rec.Code, path)
	}
	assert.Empty(t, sys.vaultChosen)
	rec := call(srv, session, http.MethodPost, "/api/onboarding/vault", false)
	var refused map[string]string
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &refused))
	assert.Equal(t, "request_invalid", refused["code"], "a refused write answers in the catalogue shape")
	assert.NotEmpty(t, refused["next"])

	req := httptest.NewRequest(http.MethodPost, "/api/onboarding/vault", strings.NewReader(`{"vault":"keychain"}`))
	req.AddCookie(session)
	req.AddCookie(&http.Cookie{Name: "kl_csrf", Value: "synthetic-csrf"})
	req.Header.Set("X-CSRF-Token", "synthetic-csrf")
	rec = httptest.NewRecorder()
	srv.TestServeHTTP(rec, req)
	assert.Equal(t, http.StatusOK, rec.Code)
	assert.Equal(t, "keychain", sys.vaultChosen)
}

func TestOnboardingRoutesFollowTheSessionScope(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		scope   ui.UISessionScope
		demo    bool
		mounted bool
	}{
		{ui.ScopeStatusOnly, false, false},
		{ui.ScopeSetup, false, true},
		{ui.ScopeAdmin, false, true},
		{ui.ScopeTokenMinting, false, true},
		{ui.ScopeAdmin, true, false},
	} {
		srv, session, _ := onboardingServer(t, c.scope, c.demo)
		rec := call(srv, session, http.MethodGet, "/api/onboarding", true)
		if c.mounted {
			assert.Equal(t, http.StatusOK, rec.Code, "%s demo=%v", c.scope, c.demo)
			assert.Contains(t, rec.Body.String(), `"copy_path":"desktop"`)
		} else {
			assert.Equal(t, http.StatusNotFound, rec.Code, "%s demo=%v", c.scope, c.demo)
		}
	}
}

func statusBody(t *testing.T, srv *ui.Server, session *http.Cookie) map[string]any {
	t.Helper()
	rec := call(srv, session, http.MethodGet, "/api/status", false)
	require.Equal(t, http.StatusOK, rec.Code)
	var body map[string]any
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &body))
	return body
}

func TestStatusReportsBrokerGatewayAndTheLastErrorFromSetupScope(t *testing.T) {
	t.Parallel()
	srv, session, sys := onboardingServer(t, ui.ScopeSetup, false)
	body := statusBody(t, srv, session)
	assert.Equal(t, map[string]any{"installed": false, "available": true}, body["broker"])
	assert.Equal(t, map[string]any{"running": false}, body["gateway"])
	assert.NotContains(t, body, "last_error")

	sys.vaultErr = onboarding.ErrKeychainUnavailable.With(errors.New("secret-service dial failed 5ecret-cause-detail"))
	rec := call(srv, session, http.MethodPost, "/api/onboarding/vault", true)
	require.Equal(t, http.StatusBadRequest, rec.Code, "an empty body is not a vault choice")
	req := httptest.NewRequest(http.MethodPost, "/api/onboarding/vault", strings.NewReader(`{"vault":"keychain"}`))
	req.AddCookie(session)
	req.AddCookie(&http.Cookie{Name: "kl_csrf", Value: "synthetic-csrf"})
	req.Header.Set("X-CSRF-Token", "synthetic-csrf")
	rec = httptest.NewRecorder()
	srv.TestServeHTTP(rec, req)
	require.Equal(t, http.StatusConflict, rec.Code)

	body = statusBody(t, srv, session)
	last, ok := body["last_error"].(map[string]any)
	require.True(t, ok, "the failure is on the status API")
	assert.Equal(t, "keychain_unavailable", last["code"])
	assert.NotEmpty(t, last["message"])
	raw, _ := json.Marshal(body)
	assert.NotContains(t, string(raw), "5ecret-cause-detail", "the cause stays out of the status")
}

func TestStatusOfAStatusOnlySessionCarriesNoComponents(t *testing.T) {
	t.Parallel()
	srv, session, _ := onboardingServer(t, ui.ScopeStatusOnly, false)
	body := statusBody(t, srv, session)
	for _, k := range []string{"broker", "gateway", "last_error"} {
		assert.NotContains(t, body, k)
	}
}

func TestOnboardingInstallsNeedAnAdminSession(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		scope ui.UISessionScope
		want  int
	}{{ui.ScopeSetup, http.StatusForbidden}, {ui.ScopeAdmin, http.StatusOK}} {
		srv, session, _ := onboardingServer(t, c.scope, false)
		req := httptest.NewRequest(http.MethodPost, "/api/onboarding/broker", strings.NewReader(`{"install":true}`))
		req.AddCookie(session)
		req.AddCookie(&http.Cookie{Name: "kl_csrf", Value: "synthetic-csrf"})
		req.Header.Set("X-CSRF-Token", "synthetic-csrf")
		rec := httptest.NewRecorder()
		srv.TestServeHTTP(rec, req)
		assert.Equal(t, c.want, rec.Code, "%s: %s", c.scope, rec.Body.String())
	}
}
