package placeholder

import (
	"net/http"
	"strings"
	"testing"

	"github.com/keylatch/keylatch/internal/audit"
)

func routedHarness(t *testing.T, allow, deny []string) *harness {
	t.Helper()
	return newHarness(t, func(c *Config, r *OpenRequest) {
		c.MaxUses = 2
		r.Template.AllowRoutes = allow
		r.Template.DenyRoutes = deny
	})
}

var inferenceRoutes = []string{"POST /v1/messages", "POST /v1/messages/count_tokens", "GET /v1/models", "GET /v1/models/*"}

func TestAllowedRouteIsForwardedWithTheSwap(t *testing.T) {
	for _, tc := range []struct{ method, target string }{
		{"POST", "/v1/messages?beta=true"},
		{"POST", "/v1/messages/"},
		{"POST", "/v1/Messages/count_tokens"},
		{"GET", "/v1/models"},
		{"GET", "/v1/models/claude-x"},
	} {
		h := routedHarness(t, inferenceRoutes, nil)
		hdr := map[string]string{"Authorization": "Bearer " + h.placeholder()}
		resp, body := h.do(h.client(false), tc.method, "https://api.stripe.com"+tc.target, nil, hdr)
		if resp.StatusCode != 200 {
			t.Fatalf("%s %s: %d %q", tc.method, tc.target, resp.StatusCode, body)
		}
		if got := h.up.requests(); len(got) != 1 || got[0].Header.Get("Authorization") != "Bearer "+realSecret {
			t.Fatalf("%s %s: upstream saw %+v", tc.method, tc.target, got)
		}
	}
}

func TestRefusedRouteNeverReachesUpstreamOrUsesTheCap(t *testing.T) {
	refused := []struct{ name, method, target string }{
		{"admin api", "GET", "/v1/organizations/org/api_keys"},
		{"key creation", "POST", "/v1/organizations/org/api_keys"},
		{"oauth exchange", "POST", "/v1/oauth/token"},
		{"wrong method", "GET", "/v1/messages"},
		{"delete model", "DELETE", "/v1/models/claude-x"},
		{"nested model", "GET", "/v1/models/a/b"},
		{"dot segments", "POST", "/v1/messages/../organizations/o/api_keys"},
		{"leading dot segments", "POST", "/v1/models/../../v1/oauth/token"},
		{"current dir", "GET", "/v1/./models"},
		{"double slash", "GET", "/v1//models"},
		{"double slash prefix", "GET", "//v1/models"},
		{"encoded dot", "POST", "/v1/messages/%2e%2e/oauth/token"},
		{"encoded dot upper", "POST", "/v1/messages/%2E%2E/oauth/token"},
		{"encoded slash", "GET", "/v1/models%2f..%2foauth%2ftoken"},
		{"encoded letter", "POST", "/v1/messag%65s"},
		{"double encoding", "GET", "/v1/models/%252e%252e"},
		{"backslash", "GET", "/v1/models%5c..%5coauth"},
		{"path parameter", "GET", "/v1/models;/../oauth/token"},
		{"suffix", "POST", "/v1/messages.json"},
		{"encoded slash dots", "POST", "/v1/messages%2F..%2Fkeys"},
		{"lowercase method", "post", "/v1/messages"},
	}
	h := routedHarness(t, inferenceRoutes, nil)
	c := h.client(false)
	hdr := map[string]string{"Authorization": "Bearer " + h.placeholder()}
	for _, tc := range refused {
		resp, body := h.do(c, tc.method, "https://api.stripe.com"+tc.target, nil, hdr)
		if resp.StatusCode != http.StatusForbidden || !strings.Contains(body, "route_not_allowed") {
			t.Errorf("%s: %d %q, want 403 route_not_allowed", tc.name, resp.StatusCode, body)
		}
	}
	if n := len(h.up.requests()); n != 0 {
		t.Fatalf("upstream contacted %d times by refused routes", n)
	}
	if h.res.calls != 0 {
		t.Errorf("credential resolved %d times for refused routes", h.res.calls)
	}
	if n := len(h.audit.actions(audit.ActionEgressDenied)); n != len(refused) {
		t.Errorf("%d egress_denied events, want %d", n, len(refused))
	}
	if strings.Contains(h.audit.dump(), realSecret) {
		t.Error("audit log holds the credential")
	}
	for i := 0; i < 2; i++ {
		if resp, body := h.do(c, "GET", "https://api.stripe.com/v1/models", nil, hdr); resp.StatusCode != 200 {
			t.Fatalf("use %d after refusals: %d %q", i+1, resp.StatusCode, body)
		}
	}
	if resp, _ := h.do(c, "GET", "https://api.stripe.com/v1/models", nil, hdr); resp.StatusCode != http.StatusTooManyRequests {
		t.Errorf("third use: %d, want 429", resp.StatusCode)
	}
}

func TestRefusalIsObserved(t *testing.T) {
	var got []Observation
	h := newHarness(t, func(c *Config, r *OpenRequest) {
		r.Template.AllowRoutes = inferenceRoutes
		r.Observe = func(o Observation) { got = append(got, o) }
	})
	h.do(h.client(false), "POST", "https://api.stripe.com/v1/oauth/token", nil, map[string]string{"Authorization": "Bearer " + h.placeholder()})
	last := got[len(got)-1]
	if last.Outcome != OutcomeRefused || last.Reason != "route_not_allowed" || last.Status != 403 || last.Substituted {
		t.Errorf("observation %+v", last)
	}
}

func TestDenyRoutesApplyWithoutAnAllowlist(t *testing.T) {
	h := routedHarness(t, nil, []string{"/v1/api_keys"})
	c := h.client(false)
	hdr := map[string]string{"Authorization": "Bearer " + h.placeholder()}
	if resp, body := h.do(c, "GET", "https://api.stripe.com/v1/api_keys", nil, hdr); resp.StatusCode != 403 || !strings.Contains(body, "route_not_allowed") {
		t.Errorf("denied route: %d %q", resp.StatusCode, body)
	}
	if resp, body := h.do(c, "GET", "https://api.stripe.com/v1/balance", nil, hdr); resp.StatusCode != 200 {
		t.Errorf("other route: %d %q", resp.StatusCode, body)
	}
}

func TestRoutesAreIgnoredWithoutASwap(t *testing.T) {
	h := routedHarness(t, inferenceRoutes, nil)
	if resp, body := h.do(h.client(false), "GET", "https://api.stripe.com/v1/organizations", nil, nil); resp.StatusCode != 200 {
		t.Errorf("request without a placeholder: %d %q", resp.StatusCode, body)
	}
}

func TestTemplateWithoutRouteListsAllowsEveryRoute(t *testing.T) {
	h := newHarness(t)
	hdr := map[string]string{"Authorization": "Bearer " + h.placeholder()}
	if resp, body := h.do(h.client(false), "GET", "https://api.stripe.com/v1/anything/../x", nil, hdr); resp.StatusCode != 200 {
		t.Errorf("%d %q", resp.StatusCode, body)
	}
}

func TestMethodOverrideHeadersAreStrippedFromSubstitutingRequests(t *testing.T) {
	h := routedHarness(t, inferenceRoutes, nil)
	hdr := map[string]string{
		"Authorization": "Bearer " + h.placeholder(), "X-HTTP-Method-Override": "DELETE",
		"X-HTTP-Method": "DELETE", "X-Method-Override": "DELETE", "X-Other": "kept",
	}
	if resp, body := h.do(h.client(false), "GET", "https://api.stripe.com/v1/models", nil, hdr); resp.StatusCode != 200 {
		t.Fatalf("%d %q", resp.StatusCode, body)
	}
	got := h.up.requests()
	if len(got) != 1 {
		t.Fatalf("upstream saw %d requests", len(got))
	}
	for _, name := range methodOverrideHeaders {
		if v := got[0].Header.Get(name); v != "" {
			t.Errorf("%s reached the provider: %q", name, v)
		}
	}
	if got[0].Header.Get("X-Other") != "kept" {
		t.Error("an unrelated header was dropped")
	}
}
