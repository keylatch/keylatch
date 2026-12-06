package gatewayctl_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/keylatch/keylatch/internal/backend"
	"github.com/keylatch/keylatch/internal/gatewayctl"
	"github.com/keylatch/keylatch/internal/presence"
)

func do(h http.Handler, method, path, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, bytes.NewBufferString(body))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func errorOf(t *testing.T, rec *httptest.ResponseRecorder) string {
	t.Helper()
	var body struct {
		Error string `json:"error"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("response is not an error object: %q", rec.Body.String())
	}
	return body.Error
}

func TestBackendRoutes(t *testing.T) {
	fb := &fakeBackends{}
	svc := gatewayctl.New(gatewayctl.Options{Env: isolatedEnv(t, nil), SigningKey: fixedKey(t), Backends: fb})
	h := svc.BackendHandler()

	if rec := do(h, http.MethodPut, "/api/backend", `{"backend":"op"}`); rec.Code != http.StatusOK {
		t.Fatalf("choose = %d %s", rec.Code, rec.Body)
	}
	rec := do(h, http.MethodGet, "/api/backend", "")
	if !strings.Contains(rec.Body.String(), `"backend":"op"`) {
		t.Errorf("current = %s", rec.Body)
	}
	if rec := do(h, http.MethodPut, "/api/backend", `{"backend":"nope"}`); rec.Code != http.StatusBadRequest {
		t.Errorf("unknown backend = %d, want 400", rec.Code)
	}
	if rec := do(h, http.MethodPut, "/api/backend", `{"backend":"op","extra":1}`); rec.Code != http.StatusBadRequest {
		t.Errorf("unknown field = %d, want 400", rec.Code)
	}

	fb.checkErr = backend.ErrLocked
	rec = do(h, http.MethodPost, "/api/backend/check", "")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"ok":false`) || !strings.Contains(rec.Body.String(), "locked") {
		t.Errorf("failed check = %d %s", rec.Code, rec.Body)
	}
	fb.checkErr = nil
	if rec := do(h, http.MethodPost, "/api/backend/check", ""); !strings.Contains(rec.Body.String(), `"ok":true`) {
		t.Errorf("check = %s", rec.Body)
	}
	if rec := do(h, http.MethodDelete, "/api/backend", ""); rec.Code != http.StatusNotFound {
		t.Errorf("unsupported method = %d, want 404", rec.Code)
	}
}

func TestBackendUnsupportedIsAnUnprocessableRequest(t *testing.T) {
	svc := gatewayctl.New(gatewayctl.Options{Env: isolatedEnv(t, nil), SigningKey: fixedKey(t)})
	rec := do(svc.BackendHandler(), http.MethodPut, "/api/backend", `{"backend":"doppler"}`)
	if rec.Code != http.StatusUnprocessableEntity && rec.Code != http.StatusBadRequest {
		t.Fatalf("a backend the build does not enable = %d %s", rec.Code, rec.Body)
	}
	if errorOf(t, rec) == "" {
		t.Error("the refusal must say why")
	}
}

func TestTokenRoutes(t *testing.T) {
	a := &approver{}
	svc := newTokenService(t, a)
	h := svc.GatewayHandler()

	rec := do(h, http.MethodPost, "/api/gateway/tokens", `{"actor":"claude-code","capabilities":["openrouter.chat.completion"],"ttl_minutes":10,"max_uses":0}`)
	if rec.Code != http.StatusCreated {
		t.Fatalf("issue = %d %s", rec.Code, rec.Body)
	}
	if rec.Header().Get("Cache-Control") != "no-store" {
		t.Error("a response that carries a token must not be cached")
	}
	var issued struct {
		Token string `json:"token"`
		ID    string `json:"id"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &issued); err != nil || issued.Token == "" || issued.ID == "" {
		t.Fatalf("issue body = %s (%v)", rec.Body, err)
	}

	list := do(h, http.MethodGet, "/api/gateway/tokens", "")
	if list.Code != http.StatusOK || strings.Contains(list.Body.String(), issued.Token) {
		t.Errorf("the token list must not repeat the secret: %d %s", list.Code, list.Body)
	}
	if st := do(h, http.MethodGet, "/api/gateway", ""); strings.Contains(st.Body.String(), issued.Token) || !strings.Contains(st.Body.String(), `"active_tokens":1`) {
		t.Errorf("status = %s", st.Body)
	}

	if rec := do(h, http.MethodDelete, "/api/gateway/tokens/"+issued.ID, ""); rec.Code != http.StatusNoContent {
		t.Fatalf("revoke = %d %s", rec.Code, rec.Body)
	}
	if rec := do(h, http.MethodDelete, "/api/gateway/tokens/a/b", ""); rec.Code != http.StatusNotFound {
		t.Errorf("nested id = %d, want 404", rec.Code)
	}
	if rec := do(h, http.MethodDelete, "/api/gateway/tokens/no-such-token", ""); rec.Code != http.StatusNotFound {
		t.Errorf("unknown id = %d, want 404", rec.Code)
	}
}

func TestIssueFailuresMapToStatuses(t *testing.T) {
	cases := map[string]struct {
		approve error
		body    string
		want    int
	}{
		"invalid":      {nil, `{"actor":"","capabilities":["openrouter.chat.completion"],"ttl_minutes":10}`, http.StatusBadRequest},
		"malformed":    {nil, `{`, http.StatusBadRequest},
		"declined":     {presence.ErrDenied, `{"actor":"a","capabilities":["openrouter.chat.completion"],"ttl_minutes":10}`, http.StatusForbidden},
		"no prompt":    {gatewayctl.ErrPresenceUnavailable, `{"actor":"a","capabilities":["openrouter.chat.completion"],"ttl_minutes":10}`, http.StatusForbidden},
		"agent parent": {presence.ErrAgentTerminal, `{"actor":"a","capabilities":["openrouter.chat.completion"],"ttl_minutes":10}`, http.StatusForbidden},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			svc := newTokenService(t, &approver{err: tc.approve})
			rec := do(svc.GatewayHandler(), http.MethodPost, "/api/gateway/tokens", tc.body)
			if rec.Code != tc.want {
				t.Fatalf("status = %d %s, want %d", rec.Code, rec.Body, tc.want)
			}
			if errorOf(t, rec) == "" {
				t.Error("the error must be explained")
			}
		})
	}
}

func TestBackendReplaceNeedsTheChangeFlow(t *testing.T) {
	fb := &fakeBackends{}
	a := &approver{}
	svc := gatewayctl.New(gatewayctl.Options{Env: isolatedEnv(t, nil), SigningKey: fixedKey(t), Backends: fb, Approve: a.approve, Record: a.record})
	h := svc.BackendHandler()

	if rec := do(h, http.MethodPut, "/api/backend", `{"backend":"op"}`); rec.Code != http.StatusOK {
		t.Fatalf("first choice = %d %s", rec.Code, rec.Body)
	}
	if len(a.summaries) != 0 {
		t.Fatalf("the first choice must not ask for approval: %q", a.summaries)
	}
	if rec := do(h, http.MethodPut, "/api/backend", `{"backend":"op"}`); rec.Code != http.StatusOK || fb.chosen != "op" {
		t.Fatalf("choosing the configured backend again = %d %s", rec.Code, rec.Body)
	}

	rec := do(h, http.MethodPut, "/api/backend", `{"backend":"bw"}`)
	if rec.Code != http.StatusConflict || fb.chosen != "op" {
		t.Fatalf("a blind replace = %d %s, backend %q; want 409 and op kept", rec.Code, rec.Body, fb.chosen)
	}
	if !strings.Contains(errorOf(t, rec), `"op"`) {
		t.Errorf("the refusal must name the configured backend: %s", rec.Body)
	}
	if rec := do(h, http.MethodPut, "/api/backend", `{"backend":"bw","replace":"keychain"}`); rec.Code != http.StatusConflict || fb.chosen != "op" {
		t.Fatalf("a replace naming the wrong backend = %d %s, backend %q", rec.Code, rec.Body, fb.chosen)
	}
	if len(a.summaries) != 0 {
		t.Fatalf("a refused replace must not reach the prompt: %q", a.summaries)
	}

	a.err = presence.ErrDenied
	if rec := do(h, http.MethodPut, "/api/backend", `{"backend":"bw","replace":"op"}`); rec.Code != http.StatusForbidden || fb.chosen != "op" {
		t.Fatalf("a denied replace = %d %s, backend %q; want 403 and op kept", rec.Code, rec.Body, fb.chosen)
	}
	if len(a.events) != 1 || a.events[0].Outcome != "denied" || a.events[0].Extra["operation"] != string(presence.ActionConfigSet) {
		t.Fatalf("the denial must be audited as a config change: %+v", a.events)
	}

	a.err = nil
	if rec := do(h, http.MethodPut, "/api/backend", `{"backend":"bw","replace":"op"}`); rec.Code != http.StatusOK || fb.chosen != "bw" {
		t.Fatalf("an approved replace = %d %s, backend %q", rec.Code, rec.Body, fb.chosen)
	}
	if len(a.summaries) != 2 || !strings.Contains(a.summaries[1], `from "op" to "bw"`) {
		t.Errorf("the prompt must say what changes: %q", a.summaries)
	}
	if len(a.events) != 2 || a.events[1].Outcome != "ok" {
		t.Errorf("the approval must be audited: %+v", a.events)
	}
}

func TestBackendReplaceIsRefusedWhenTheAuditLogFails(t *testing.T) {
	fb := &fakeBackends{chosen: "op"}
	a := &approver{recordErr: errors.New("disk full")}
	svc := gatewayctl.New(gatewayctl.Options{Env: isolatedEnv(t, nil), SigningKey: fixedKey(t), Backends: fb, Approve: a.approve, Record: a.record})
	rec := do(svc.BackendHandler(), http.MethodPut, "/api/backend", `{"backend":"bw","replace":"op"}`)
	if rec.Code != http.StatusServiceUnavailable || fb.chosen != "op" {
		t.Fatalf("replace without an audit log = %d %s, backend %q; want 503 and op kept", rec.Code, rec.Body, fb.chosen)
	}
}

func TestBackendReplaceAsksOnlyForAChangeThatCanHappen(t *testing.T) {
	fb := &fakeBackends{chosen: "op"}
	a := &approver{}
	svc := gatewayctl.New(gatewayctl.Options{Env: isolatedEnv(t, nil), SigningKey: fixedKey(t), Backends: fb, Approve: a.approve, Record: a.record})
	rec := do(svc.BackendHandler(), http.MethodPut, "/api/backend", `{"backend":"doppler","replace":"op"}`)
	if rec.Code != http.StatusUnprocessableEntity && rec.Code != http.StatusBadRequest {
		t.Fatalf("replace with a backend the build refuses = %d %s", rec.Code, rec.Body)
	}
	if len(a.summaries) != 0 || len(a.events) != 0 || fb.chosen != "op" {
		t.Fatalf("a refused backend must not reach the prompt or the audit log: %q %+v, backend %q", a.summaries, a.events, fb.chosen)
	}
}

func TestBackendReplaceIsRefusedWhenTheConfigChangedDuringApproval(t *testing.T) {
	fb := &fakeBackends{chosen: "op"}
	a := &approver{}
	approve := func(ctx context.Context, action presence.Action, summary string) error {
		// Another writer changes the configuration while the prompt is open.
		fb.mu.Lock()
		fb.chosen = "keychain"
		fb.mu.Unlock()
		return a.approve(ctx, action, summary)
	}
	svc := gatewayctl.New(gatewayctl.Options{Env: isolatedEnv(t, nil), SigningKey: fixedKey(t), Backends: fb, Approve: approve, Record: a.record})
	rec := do(svc.BackendHandler(), http.MethodPut, "/api/backend", `{"backend":"bw","replace":"op"}`)
	if rec.Code != http.StatusConflict || fb.chosen != "keychain" {
		t.Fatalf("an approval for a configuration that moved = %d %s, backend %q; want 409 and keychain kept", rec.Code, rec.Body, fb.chosen)
	}
}

func TestBackendStoredUnderAnUnknownNameCanBeReplacedByThatName(t *testing.T) {
	fb := &fakeBackends{chosen: "legacy-vault"}
	a := &approver{}
	svc := gatewayctl.New(gatewayctl.Options{Env: isolatedEnv(t, nil), SigningKey: fixedKey(t), Backends: fb, Approve: a.approve, Record: a.record})
	h := svc.BackendHandler()
	if rec := do(h, http.MethodPut, "/api/backend", `{"backend":"bw"}`); rec.Code != http.StatusConflict {
		t.Fatalf("a blind replace = %d %s", rec.Code, rec.Body)
	}
	if rec := do(h, http.MethodPut, "/api/backend", `{"backend":"bw","replace":"legacy-vault"}`); rec.Code != http.StatusOK || fb.chosen != "bw" {
		t.Fatalf("replace naming the stored backend = %d %s, backend %q", rec.Code, rec.Body, fb.chosen)
	}
}
