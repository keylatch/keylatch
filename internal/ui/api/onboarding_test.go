package api_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/keylatch/keylatch/internal/onboarding"
	"github.com/keylatch/keylatch/internal/onboardsys"
	"github.com/keylatch/keylatch/internal/registry"
	"github.com/keylatch/keylatch/internal/ui/api"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// onboardingKey is key material for the tests; it is not shaped like any provider's.
const onboardingKey = "onboarding-test-key-material-0001"

type fakeSystem struct {
	vault          string
	vaultErr       error
	states         []onboardsys.VaultState
	brokerUp       bool
	brokerPlatform error
	brokerErr      error
	agents         []onboardsys.Agent
	agentErr       error
	check          onboardsys.Check
	checkErr       error
	tryRes         onboardsys.TryResult
	tryErr         error
	tried          []string

	chosen     string
	installed  int
	agentCalls []string
	dryRuns    []bool
}

func (f *fakeSystem) ConfiguredVault() string { return f.vault }
func (f *fakeSystem) VaultStates(context.Context) []onboardsys.VaultState {
	return f.states
}
func (f *fakeSystem) ChooseVault(_ context.Context, id string) error {
	f.chosen = id
	if f.vaultErr == nil {
		f.vault = id
	}
	return f.vaultErr
}
func (f *fakeSystem) BrokerInstalled() bool      { return f.brokerUp }
func (f *fakeSystem) BrokerPlatformError() error { return f.brokerPlatform }
func (f *fakeSystem) InstallBroker(context.Context) error {
	f.installed++
	if f.brokerErr == nil {
		f.brokerUp = true
	}
	return f.brokerErr
}
func (f *fakeSystem) Agents() []onboardsys.Agent { return f.agents }
func (f *fakeSystem) AgentInstalled() bool {
	for _, a := range f.agents {
		if a.Installed {
			return true
		}
	}
	return false
}
func (f *fakeSystem) InstallAgents(_ context.Context, ids []string, dry bool) ([]onboardsys.AgentResult, error) {
	f.agentCalls = append(f.agentCalls, ids...)
	f.dryRuns = append(f.dryRuns, dry)
	if f.agentErr != nil {
		return nil, f.agentErr
	}
	var out []onboardsys.AgentResult
	for _, id := range ids {
		out = append(out, onboardsys.AgentResult{ID: id, Changed: true, Written: !dry, Diffs: []string{"+guard"}})
	}
	return out, nil
}
func (f *fakeSystem) Try(_ context.Context, provider string) (onboardsys.TryResult, error) {
	f.tried = append(f.tried, provider)
	return f.tryRes, f.tryErr
}
func (f *fakeSystem) RunCheck(context.Context) (onboardsys.Check, error) { return f.check, f.checkErr }

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func providerAnswers(status int) *http.Client {
	return &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader("{}")), Header: http.Header{}}, nil
	})}
}

type catalog []registry.ConnectionTemplate

func (c catalog) List() []registry.ConnectionTemplate { return c }

func newOnboarding(sys *fakeSystem, goos string) *api.OnboardingHandlers {
	return &api.OnboardingHandlers{
		System:     sys,
		GOOS:       goos,
		CanInstall: true,
		Wizard:     &api.WizardHandlers{Store: newAPIMemoryStore()},
	}
}

func onboardingCall(t *testing.T, h http.Handler, method, path, body string) (int, map[string]any, string) {
	t.Helper()
	var rd io.Reader
	if body != "" {
		rd = bytes.NewBufferString(body)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(method, path, rd))
	var out map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	return rec.Code, out, rec.Body.String()
}

func stepStatuses(body map[string]any) map[string]string {
	out := map[string]string{}
	for _, s := range body["steps"].([]any) {
		m := s.(map[string]any)
		out[m["id"].(string)] = m["status"].(string)
	}
	return out
}

func TestOnboardingState_SixStepsInOrderWithCopyKeys(t *testing.T) {
	h := newOnboarding(&fakeSystem{}, "linux")
	code, body, _ := onboardingCall(t, h, http.MethodGet, "/api/onboarding", "")
	require.Equal(t, http.StatusOK, code)

	var ids []string
	for _, s := range body["steps"].([]any) {
		ids = append(ids, s.(map[string]any)["id"].(string))
	}
	assert.Equal(t, []string{"vault", "connect", "broker", "agents", "check", "try"}, ids)
	assert.Equal(t, "desktop", body["copy_path"])
	assert.Equal(t, []any{"vault", "connect", "broker", "agents", "check", "try"}, body["copy_keys"])
	assert.Equal(t, "vault", body["next"])
	assert.Equal(t, false, body["complete"])
	assert.Equal(t, []any{}, body["extras"], "linux has no extras")
}

func TestOnboardingState_RerunShowsCompletedStepsAsDone(t *testing.T) {
	sys := &fakeSystem{vault: "keychain", brokerUp: true, agents: []onboardsys.Agent{{ID: "claude-code", Installed: true}}}
	h := newOnboarding(sys, "linux")
	initAPIRegistry(t)
	h.HTTPClient = providerAnswers(200)
	code, _, _ := onboardingCall(t, h, http.MethodPost, "/api/onboarding/connect", `{"provider":"openrouter","api_key":"`+onboardingKey+`"}`)
	require.Equal(t, http.StatusOK, code)

	_, body, _ := onboardingCall(t, h, http.MethodGet, "/api/onboarding", "")
	st := stepStatuses(body)
	for _, id := range []string{"vault", "connect", "broker", "agents"} {
		assert.Equal(t, "done", st[id], id)
	}
	assert.Equal(t, "pending", st["check"])
	assert.Equal(t, "check", body["next"])
}

func TestOnboardingState_ExtrasAreGenericAndEndpointSecurityIsHiddenByDefault(t *testing.T) {
	h := newOnboarding(&fakeSystem{}, "darwin")
	_, body, _ := onboardingCall(t, h, http.MethodGet, "/api/onboarding", "")
	assert.Equal(t, []any{}, body["extras"])

	h = newOnboarding(&fakeSystem{}, "darwin")
	h.EndpointSecurity = true
	_, body, _ = onboardingCall(t, h, http.MethodGet, "/api/onboarding", "")
	extras := body["extras"].([]any)
	require.Len(t, extras, 1)
	assert.Equal(t, onboarding.ExtraEndpointSecurity, extras[0].(map[string]any)["id"])
}

func TestOnboardingState_BrokerSkippedWhereThePlatformCannotRunIt(t *testing.T) {
	h := newOnboarding(&fakeSystem{brokerPlatform: errors.New("systemd is not running")}, "linux")
	_, body, _ := onboardingCall(t, h, http.MethodGet, "/api/onboarding", "")
	for _, s := range body["steps"].([]any) {
		m := s.(map[string]any)
		if m["id"] == "broker" {
			assert.Equal(t, "skipped", m["status"])
			assert.Contains(t, m["note"], "Systemd is not running")
		}
	}
	_, broker, _ := onboardingCall(t, h, http.MethodGet, "/api/onboarding/broker", "")
	assert.Equal(t, false, broker["available"])
}

func TestOnboardingVault_ThreeChoicesInOrder(t *testing.T) {
	sys := &fakeSystem{states: []onboardsys.VaultState{
		{ID: "keychain", Installed: true, SignedIn: true},
		{ID: "1password", Installed: true},
		{ID: "bitwarden"},
	}}
	h := newOnboarding(sys, "linux")
	code, body, _ := onboardingCall(t, h, http.MethodGet, "/api/onboarding/vault", "")
	require.Equal(t, http.StatusOK, code)
	choices := body["choices"].([]any)
	require.Len(t, choices, 3)
	var ids, labels []string
	for _, c := range choices {
		m := c.(map[string]any)
		ids, labels = append(ids, m["id"].(string)), append(labels, m["label"].(string))
	}
	assert.Equal(t, []string{"keychain", "1password", "bitwarden"}, ids)
	assert.Equal(t, []string{"OS keychain", "1Password", "Bitwarden"}, labels)
	assert.Equal(t, true, choices[1].(map[string]any)["installed"])
	assert.Equal(t, false, choices[1].(map[string]any)["signed_in"])
	assert.Equal(t, false, choices[2].(map[string]any)["installed"])
}

func TestOnboardingVault_ChoosePersistsAndFailuresCarryTheNextCommand(t *testing.T) {
	sys := &fakeSystem{}
	h := newOnboarding(sys, "linux")

	code, body, _ := onboardingCall(t, h, http.MethodPost, "/api/onboarding/vault", `{"vault":"keychain"}`)
	require.Equal(t, http.StatusOK, code)
	assert.Equal(t, true, body["ok"])
	assert.Equal(t, "keychain", sys.chosen)

	code, body, _ = onboardingCall(t, h, http.MethodPost, "/api/onboarding/vault", `{"vault":"lastpass"}`)
	assert.Equal(t, http.StatusBadRequest, code)
	assert.Equal(t, "vault_unknown", body["code"])
	assert.NotEmpty(t, body["next"])
	assert.Equal(t, "keychain", sys.chosen, "an unknown vault never reaches the system")
}

func TestOnboardingErrors_NeverCarryTheCause(t *testing.T) {
	const secretCause = "dial unix /run/user/1000/keyring/control: token 5ecret-cause-detail"
	sys := &fakeSystem{vaultErr: onboarding.ErrKeychainUnavailable.With(errors.New(secretCause))}
	h := newOnboarding(sys, "linux")
	code, body, raw := onboardingCall(t, h, http.MethodPost, "/api/onboarding/vault", `{"vault":"keychain"}`)
	assert.Equal(t, http.StatusConflict, code)
	assert.Equal(t, "keychain_unavailable", body["code"])
	assert.NotEmpty(t, body["message"])
	assert.NotEmpty(t, body["next"])
	assert.NotContains(t, raw, "5ecret-cause-detail")
	assert.Len(t, body, 3, "only code, message and next")

	// The failed step shows its public error in the state.
	_, state, raw := onboardingCall(t, h, http.MethodGet, "/api/onboarding", "")
	assert.Equal(t, "failed", stepStatuses(state)["vault"])
	assert.NotContains(t, raw, "5ecret-cause-detail")

	// An error from outside the catalogue is replaced by the step's own.
	sys.vaultErr = errors.New("raw failure with " + secretCause)
	code, body, raw = onboardingCall(t, h, http.MethodPost, "/api/onboarding/vault", `{"vault":"bitwarden"}`)
	assert.Equal(t, http.StatusConflict, code)
	assert.Equal(t, "vault_locked", body["code"])
	assert.NotContains(t, raw, "5ecret-cause-detail")
	assert.NotEmpty(t, body["next"])
}

func TestOnboardingConnect_SearchRanksPrefixThenSubstringThenLetters(t *testing.T) {
	h := newOnboarding(&fakeSystem{}, "linux")
	h.Wizard.ProviderSource = catalog{
		{Provider: "sentry", DisplayName: "Sentry", Category: "observability"},
		{Provider: "openai", DisplayName: "OpenAI", Category: "ai"},
		{Provider: "anthropic", DisplayName: "Anthropic", Category: "ai"},
		{Provider: "openrouter", DisplayName: "OpenRouter", Category: "ai"},
	}
	slugs := func(q string) []string {
		_, body, _ := onboardingCall(t, h, http.MethodGet, "/api/onboarding/connect/search?q="+q, "")
		var out []string
		for _, r := range body["results"].([]any) {
			out = append(out, r.(map[string]any)["slug"].(string))
		}
		return out
	}
	assert.Equal(t, []string{"anthropic", "openai", "openrouter", "sentry"}, slugs(""))
	assert.Equal(t, []string{"openai", "openrouter"}, slugs("open"))
	assert.Equal(t, []string{"anthropic"}, slugs("tropic"))
	assert.Equal(t, []string{"openai"}, slugs("opnai"), "letters in order match")
	assert.Empty(t, slugs("zzzz"))

	_, body, _ := onboardingCall(t, h, http.MethodGet, "/api/onboarding/connect/search?q=sentry", "")
	first := body["results"].([]any)[0].(map[string]any)
	assert.Equal(t, "api_key", first["fields"].([]any)[0].(map[string]any)["name"])
}

func TestOnboardingConnect_StoresVerifiesAndNeverEchoesTheKey(t *testing.T) {
	initAPIRegistry(t)
	h := newOnboarding(&fakeSystem{}, "linux")
	h.HTTPClient = providerAnswers(200)
	store := h.Wizard.Store.(*apiMemoryStore)

	code, body, raw := onboardingCall(t, h, http.MethodPost, "/api/onboarding/connect", `{"provider":"openrouter","api_key":"`+onboardingKey+`"}`)
	require.Equal(t, http.StatusOK, code, raw)
	assert.Equal(t, "stored", body["status"])
	assert.NotContains(t, raw, onboardingKey)
	assert.NotEmpty(t, store.entries)

	_, state, _ := onboardingCall(t, h, http.MethodGet, "/api/onboarding", "")
	assert.Equal(t, "done", stepStatuses(state)["connect"])

	// A key for a connection that exists is not written and the old key is not
	// checked: replacing it is a decision for a person at a terminal.
	h.HTTPClient = providerAnswers(500)
	code, body, raw = onboardingCall(t, h, http.MethodPost, "/api/onboarding/connect", `{"provider":"openrouter","api_key":"`+onboardingKey+`2"}`)
	require.Equal(t, http.StatusConflict, code)
	assert.Equal(t, "connect_replace", body["code"])
	assert.Equal(t, "keylatch connection add <provider>", body["next"])
	assert.NotContains(t, raw, onboardingKey)
}

func TestOnboardingConnect_ProviderTroubleKeepsTheKeyAndAllowsAnotherCheck(t *testing.T) {
	initAPIRegistry(t)
	for name, status := range map[string]int{"provider outage": 500, "rate limit": 429, "missing scope": 403} {
		t.Run(name, func(t *testing.T) {
			h := newOnboarding(&fakeSystem{}, "linux")
			h.HTTPClient = providerAnswers(status)
			store := h.Wizard.Store.(*apiMemoryStore)

			code, body, raw := onboardingCall(t, h, http.MethodPost, "/api/onboarding/connect", `{"provider":"openrouter","api_key":"`+onboardingKey+`"}`)

			assert.Equal(t, http.StatusServiceUnavailable, code)
			assert.Equal(t, "connect_retry", body["code"])
			assert.NotEmpty(t, body["next"])
			assert.NotContains(t, raw, onboardingKey)
			assert.NotEmpty(t, store.entries, "a key the provider did not reject is kept")

			h.HTTPClient = providerAnswers(200)
			code, _, raw = onboardingCall(t, h, http.MethodPost, "/api/onboarding/connect/verify", `{"provider":"openrouter"}`)
			assert.Equal(t, http.StatusOK, code, raw)
		})
	}
}

func TestOnboardingConnect_ARejectedKeyIsNotKept(t *testing.T) {
	initAPIRegistry(t)
	h := newOnboarding(&fakeSystem{}, "linux")
	h.HTTPClient = providerAnswers(401)
	store := h.Wizard.Store.(*apiMemoryStore)

	code, body, raw := onboardingCall(t, h, http.MethodPost, "/api/onboarding/connect", `{"provider":"openrouter","api_key":"`+onboardingKey+`"}`)
	assert.Equal(t, http.StatusUnprocessableEntity, code)
	assert.Equal(t, "connect_verify_failed", body["code"])
	assert.NotEmpty(t, body["next"])
	assert.NotContains(t, raw, onboardingKey)
	assert.Empty(t, store.entries, "the connection was not saved")

	_, state, _ := onboardingCall(t, h, http.MethodGet, "/api/onboarding", "")
	assert.Equal(t, "failed", stepStatuses(state)["connect"])
}

func TestOnboardingConnect_BadRequestsAreCatalogueErrors(t *testing.T) {
	initAPIRegistry(t)
	h := newOnboarding(&fakeSystem{}, "linux")
	h.HTTPClient = providerAnswers(200)
	cases := []struct{ name, body, code string }{
		{"not json", `{`, "request_invalid"},
		{"unknown field", `{"provider":"openrouter","api_key":"x","extra":1}`, "request_invalid"},
		{"no provider", `{"api_key":"` + onboardingKey + `"}`, "request_invalid"},
		{"unknown provider", `{"provider":"no-such-provider","api_key":"` + onboardingKey + `"}`, "provider_unknown"},
		{"no key", `{"provider":"openrouter"}`, "key_required"},
		{"blank key", `{"provider":"openrouter","api_key":"   "}`, "key_required"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			code, body, raw := onboardingCall(t, h, http.MethodPost, "/api/onboarding/connect", c.body)
			assert.Equal(t, http.StatusBadRequest, code)
			assert.Equal(t, c.code, body["code"])
			assert.NotEmpty(t, body["next"])
			assert.NotContains(t, raw, onboardingKey)
		})
	}
	// Bad input is not a failed step.
	_, state, _ := onboardingCall(t, h, http.MethodGet, "/api/onboarding", "")
	assert.Equal(t, "pending", stepStatuses(state)["connect"])
}

func TestOnboardingConnect_WithoutAStoreFailsClosed(t *testing.T) {
	initAPIRegistry(t)
	h := newOnboarding(&fakeSystem{}, "linux")
	h.Wizard.Store = nil
	code, body, _ := onboardingCall(t, h, http.MethodPost, "/api/onboarding/connect", `{"provider":"openrouter","api_key":"`+onboardingKey+`"}`)
	assert.Equal(t, http.StatusServiceUnavailable, code)
	assert.Equal(t, "vault_locked", body["code"])
}

func TestOnboardingBroker_InstallSkipAndFailure(t *testing.T) {
	sys := &fakeSystem{}
	h := newOnboarding(sys, "linux")
	code, body, _ := onboardingCall(t, h, http.MethodPost, "/api/onboarding/broker", `{"install":true}`)
	require.Equal(t, http.StatusOK, code)
	assert.Equal(t, true, body["installed"])
	assert.Equal(t, 1, sys.installed)
	_, state, _ := onboardingCall(t, h, http.MethodGet, "/api/onboarding", "")
	assert.Equal(t, "done", stepStatuses(state)["broker"])

	sys = &fakeSystem{brokerErr: onboarding.ErrBrokerInstallFailed.With(errors.New("pkexec: dismissed 5ecret-cause-detail"))}
	h = newOnboarding(sys, "linux")
	code, body, raw := onboardingCall(t, h, http.MethodPost, "/api/onboarding/broker", `{"install":true}`)
	assert.Equal(t, http.StatusInternalServerError, code)
	assert.Equal(t, "broker_install_failed", body["code"])
	assert.Equal(t, "keylatch setup broker", body["next"])
	assert.NotContains(t, raw, "5ecret-cause-detail")

	code, body, _ = onboardingCall(t, h, http.MethodPost, "/api/onboarding/broker", `{"install":false}`)
	require.Equal(t, http.StatusOK, code)
	assert.Equal(t, true, body["skipped"])
	_, state, _ = onboardingCall(t, h, http.MethodGet, "/api/onboarding", "")
	assert.Equal(t, "skipped", stepStatuses(state)["broker"])
}

func TestOnboardingBroker_UnavailablePlatformIsAConflict(t *testing.T) {
	sys := &fakeSystem{brokerErr: onboarding.ErrBrokerUnavailable.With(errors.New("no systemd"))}
	h := newOnboarding(sys, "linux")
	code, body, _ := onboardingCall(t, h, http.MethodPost, "/api/onboarding/broker", `{"install":true}`)
	assert.Equal(t, http.StatusConflict, code)
	assert.Equal(t, "broker_unavailable", body["code"])
}

func TestOnboardingAgents_DetectDryRunThenInstall(t *testing.T) {
	sys := &fakeSystem{agents: []onboardsys.Agent{{ID: "claude-code", Name: "Claude Code", Present: true}, {ID: "codex", Name: "Codex"}}}
	h := newOnboarding(sys, "linux")

	_, body, _ := onboardingCall(t, h, http.MethodGet, "/api/onboarding/agents", "")
	assert.Len(t, body["agents"], 2)

	code, body, _ := onboardingCall(t, h, http.MethodPost, "/api/onboarding/agents", `{"agents":["claude-code"],"dry_run":true}`)
	require.Equal(t, http.StatusOK, code)
	assert.Equal(t, true, body["dry_run"])
	assert.Equal(t, []bool{true}, sys.dryRuns)
	_, state, _ := onboardingCall(t, h, http.MethodGet, "/api/onboarding", "")
	assert.Equal(t, "pending", stepStatuses(state)["agents"], "a dry run changes nothing")

	code, _, _ = onboardingCall(t, h, http.MethodPost, "/api/onboarding/agents", `{"agents":["claude-code"]}`)
	require.Equal(t, http.StatusOK, code)
	_, state, _ = onboardingCall(t, h, http.MethodGet, "/api/onboarding", "")
	assert.Equal(t, "done", stepStatuses(state)["agents"])
}

func TestOnboardingAgents_NoneChosenSkipsAndFailureNamesTheNextCommand(t *testing.T) {
	sys := &fakeSystem{}
	h := newOnboarding(sys, "linux")
	code, body, _ := onboardingCall(t, h, http.MethodPost, "/api/onboarding/agents", `{"agents":[]}`)
	require.Equal(t, http.StatusOK, code)
	assert.Equal(t, true, body["skipped"])

	code, body, _ = onboardingCall(t, h, http.MethodPost, "/api/onboarding/agents", `{"agents":[],"dry_run":true}`)
	assert.Equal(t, http.StatusBadRequest, code)
	assert.Equal(t, "no_agents", body["code"])

	sys.agentErr = onboarding.ErrAgentSetupFailed.With(errors.New("write /home/u/.claude/settings.json: 5ecret-cause-detail"))
	code, body, raw := onboardingCall(t, h, http.MethodPost, "/api/onboarding/agents", `{"agents":["claude-code"]}`)
	assert.Equal(t, http.StatusInternalServerError, code)
	assert.Equal(t, "agent_setup_failed", body["code"])
	assert.NotEmpty(t, body["next"])
	assert.NotContains(t, raw, "5ecret-cause-detail")
}

func TestOnboardingCheck_SummaryAndFailure(t *testing.T) {
	sys := &fakeSystem{check: onboardsys.Check{Healthy: true, Passed: 8, Total: 8, Problems: []onboardsys.Problem{}}}
	h := newOnboarding(sys, "linux")
	code, body, _ := onboardingCall(t, h, http.MethodPost, "/api/onboarding/check", "")
	require.Equal(t, http.StatusOK, code)
	assert.Equal(t, true, body["ok"])
	_, state, _ := onboardingCall(t, h, http.MethodGet, "/api/onboarding", "")
	assert.Equal(t, "done", stepStatuses(state)["check"])

	sys.check = onboardsys.Check{Healthy: false, Passed: 6, Total: 8, Problems: []onboardsys.Problem{{Name: "gateway", Detail: "not running", Fix: "keylatch gateway up"}}}
	code, body, _ = onboardingCall(t, h, http.MethodPost, "/api/onboarding/check", "")
	require.Equal(t, http.StatusOK, code)
	assert.Equal(t, false, body["ok"])
	problems := body["check"].(map[string]any)["problems"].([]any)
	assert.Equal(t, "keylatch gateway up", problems[0].(map[string]any)["fix"])
	_, state, _ = onboardingCall(t, h, http.MethodGet, "/api/onboarding", "")
	assert.Equal(t, "failed", stepStatuses(state)["check"])

	sys.checkErr = errors.New("doctor crashed at /home/u")
	code, body, raw := onboardingCall(t, h, http.MethodPost, "/api/onboarding/check", "")
	assert.Equal(t, http.StatusInternalServerError, code)
	assert.Equal(t, "check_failed", body["code"])
	assert.NotContains(t, raw, "/home/u")
}

func TestOnboardingTry_GoesThroughTheSystemAndShowsOnlyTheStatus(t *testing.T) {
	initAPIRegistry(t)
	sys := &fakeSystem{tryRes: onboardsys.TryResult{OK: true, HTTP: 200, Took: 120 * time.Millisecond}}
	h := newOnboarding(sys, "linux")
	h.HTTPClient = providerAnswers(200)
	onboardingCall(t, h, http.MethodPost, "/api/onboarding/connect", `{"provider":"openrouter","api_key":"`+onboardingKey+`"}`)

	code, body, raw := onboardingCall(t, h, http.MethodPost, "/api/onboarding/try", `{}`)
	require.Equal(t, http.StatusOK, code, raw)
	assert.Equal(t, "openrouter", body["provider"], "the first connection is used when none is named")
	assert.Equal(t, []string{"openrouter"}, sys.tried)
	assert.Equal(t, "status: ok\nhttp: 200\ntook: 120ms\nbody: hidden", body["response"])
	assert.NotContains(t, raw, onboardingKey)

	_, state, _ := onboardingCall(t, h, http.MethodGet, "/api/onboarding", "")
	assert.Equal(t, "done", stepStatuses(state)["try"])
}

func TestOnboardingTry_RefusalsNameTheNextCommandAndKeepTheCauseOut(t *testing.T) {
	initAPIRegistry(t)
	for _, c := range []struct {
		name   string
		err    error
		status int
		code   string
	}{
		{"policy refuses commands you run yourself", onboarding.ErrTryPolicy, http.StatusConflict, "try_policy"},
		{"no generic request", onboarding.ErrTryNotRunnable, http.StatusConflict, "try_not_runnable"},
		{"the request failed", onboarding.ErrTryFailed.With(errors.New("exit status 22 at /home/u")), http.StatusBadGateway, "try_failed"},
	} {
		t.Run(c.name, func(t *testing.T) {
			h := newOnboarding(&fakeSystem{tryErr: c.err}, "linux")
			code, body, raw := onboardingCall(t, h, http.MethodPost, "/api/onboarding/try", `{"provider":"openrouter"}`)
			assert.Equal(t, c.status, code)
			assert.Equal(t, c.code, body["code"])
			assert.True(t, strings.HasPrefix(body["next"].(string), "keylatch"))
			assert.NotContains(t, raw, "/home/u")
		})
	}
}

func TestOnboardingTry_NothingConnectedIsACatalogueError(t *testing.T) {
	initAPIRegistry(t)
	h := newOnboarding(&fakeSystem{}, "linux")
	code, body, _ := onboardingCall(t, h, http.MethodPost, "/api/onboarding/try", `{}`)
	assert.Equal(t, http.StatusBadRequest, code)
	assert.NotEmpty(t, body["next"])
}

func TestOnboardingRoutes_MethodsAndUnknownPaths(t *testing.T) {
	h := newOnboarding(&fakeSystem{}, "linux")
	for _, c := range []struct{ method, path string }{
		{http.MethodPost, "/api/onboarding"},
		{http.MethodDelete, "/api/onboarding/vault"},
		{http.MethodGet, "/api/onboarding/check"},
		{http.MethodGet, "/api/onboarding/try"},
	} {
		code, body, _ := onboardingCall(t, h, c.method, c.path, "")
		assert.Equal(t, http.StatusMethodNotAllowed, code, c.method+" "+c.path)
		assert.NotEmpty(t, body["next"])
	}
	code, body, _ := onboardingCall(t, h, http.MethodGet, "/api/onboarding/nope", "")
	assert.Equal(t, http.StatusNotFound, code)
	assert.Equal(t, "request_invalid", body["code"], "an unknown route answers in the catalogue shape")
	assert.NotEmpty(t, body["next"])
}

func TestOnboardingEveryErrorBodyNamesANextCommand(t *testing.T) {
	// The catalogue is the only source of error bodies; each entry has all three parts.
	for _, e := range onboarding.Catalogue() {
		p := e.Public()
		assert.NotEmpty(t, p.Code)
		assert.NotEmpty(t, p.Message, p.Code)
		assert.True(t, strings.HasPrefix(p.Next, "keylatch ") || slices.ContainsFunc(onboarding.DockerCommandPrefixes, func(prefix string) bool {
			return strings.HasPrefix(p.Next, prefix)
		}), p.Code)
	}
}

func TestErrorLog_KeepsTheLastFailureAndToleratesNil(t *testing.T) {
	var none *api.ErrorLog
	none.Record("x", "dropped")
	assert.Nil(t, none.Last())

	l := &api.ErrorLog{}
	assert.Nil(t, l.Last())
	l.Record("first", "one")
	l.Record("second", "two")
	last := l.Last()
	require.NotNil(t, last)
	assert.Equal(t, "second", last.Code)
	assert.Equal(t, "two", last.Message)
	assert.False(t, last.At.IsZero())
}

func TestOnboardingFailuresAreRecordedForTheStatusAPI(t *testing.T) {
	sys := &fakeSystem{brokerErr: onboarding.ErrBrokerInstallFailed.With(errors.New("pkexec: 5ecret-cause-detail"))}
	h := newOnboarding(sys, "linux")
	h.Errors = &api.ErrorLog{}
	onboardingCall(t, h, http.MethodPost, "/api/onboarding/broker", `{"install":true}`)
	last := h.Errors.Last()
	require.NotNil(t, last)
	assert.Equal(t, "broker_install_failed", last.Code)
	assert.NotContains(t, last.Message, "5ecret-cause-detail")
}

func TestOnboardingInstalls_NeedAnAdminSession(t *testing.T) {
	sys := &fakeSystem{agents: []onboardsys.Agent{{ID: "claude-code", Present: true}}}
	h := newOnboarding(sys, "linux")
	h.CanInstall = false

	code, body, _ := onboardingCall(t, h, http.MethodPost, "/api/onboarding/broker", `{"install":true}`)
	assert.Equal(t, http.StatusForbidden, code)
	assert.Equal(t, "admin_required", body["code"])
	code, body, _ = onboardingCall(t, h, http.MethodPost, "/api/onboarding/agents", `{"agents":["claude-code"]}`)
	assert.Equal(t, http.StatusForbidden, code)
	assert.Equal(t, "admin_required", body["code"])
	assert.Zero(t, sys.installed)
	assert.Empty(t, sys.agentCalls)

	code, _, _ = onboardingCall(t, h, http.MethodPost, "/api/onboarding/agents", `{"agents":["claude-code"],"dry_run":true}`)
	assert.Equal(t, http.StatusOK, code, "reviewing the changes writes nothing")
	code, _, _ = onboardingCall(t, h, http.MethodPost, "/api/onboarding/broker", `{"install":false}`)
	assert.Equal(t, http.StatusOK, code, "declining needs no rights")
}

func TestOnboardingBroker_BusyAndPausedInstallsAreNotFailedSteps(t *testing.T) {
	for _, c := range []struct {
		err  error
		code string
	}{{onboarding.ErrBrokerBusy, "broker_busy"}, {onboarding.ErrBrokerCooldown, "broker_cooldown"}} {
		h := newOnboarding(&fakeSystem{brokerErr: c.err}, "linux")
		code, body, _ := onboardingCall(t, h, http.MethodPost, "/api/onboarding/broker", `{"install":true}`)
		assert.Equal(t, http.StatusTooManyRequests, code)
		assert.Equal(t, c.code, body["code"])
		_, state, _ := onboardingCall(t, h, http.MethodGet, "/api/onboarding", "")
		assert.Equal(t, "pending", stepStatuses(state)["broker"])
	}
}

func TestOnboardingVault_AnotherVaultAlreadySetIsAConflictWithTheTerminalCommand(t *testing.T) {
	h := newOnboarding(&fakeSystem{vault: "1password", vaultErr: onboarding.ErrVaultAlreadySet}, "linux")
	code, body, _ := onboardingCall(t, h, http.MethodPost, "/api/onboarding/vault", `{"vault":"bitwarden"}`)
	assert.Equal(t, http.StatusConflict, code)
	assert.Equal(t, "vault_already_set", body["code"])
	assert.Equal(t, "keylatch setup vault", body["next"])
}

func TestErrorLog_ClearsOnASuccessfulStepAndIgnoresOldFailures(t *testing.T) {
	sys := &fakeSystem{brokerErr: errors.New("denied")}
	h := newOnboarding(sys, "linux")
	h.Errors = &api.ErrorLog{}

	onboardingCall(t, h, http.MethodPost, "/api/onboarding/broker", `{"install":true}`)
	require.NotNil(t, h.Errors.Last())

	sys.brokerErr = nil
	onboardingCall(t, h, http.MethodPost, "/api/onboarding/broker", `{"install":true}`)
	assert.Nil(t, h.Errors.Last(), "a step that worked ends the last error")

	h.Errors.Record("x", "old")
	assert.NotNil(t, h.Errors.Last())
	h.Errors.RecordAt("x", "old", time.Now().Add(-10*time.Minute))
	assert.Nil(t, h.Errors.Last(), "an error nothing repeated is dropped after a few minutes")
}
