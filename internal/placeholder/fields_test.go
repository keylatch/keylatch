package placeholder

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"maps"
	"net"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"

	"github.com/keylatch/keylatch/internal/registry"
	"github.com/keylatch/keylatch/templates/providers"
)

// twoFieldTemplate binds a primary key and an opt-in token, each with its own shape.
func twoFieldTemplate() registry.ConnectionTemplate {
	hosts := []string{"api.stripe.com"}
	return registry.ConnectionTemplate{
		Provider: "stripe",
		Hosts:    hosts,
		Slots: []registry.Slot{
			{Field: "secret_key", In: registry.SlotHeader, Name: "X-Api-Key", Hosts: hosts},
			{Field: "setup_token", In: registry.SlotHeader, Name: "Authorization", Scheme: "Bearer", Hosts: hosts},
		},
		PlaceholderShape: registry.PlaceholderShape{Prefix: "sk_", MinLength: 32},
		FieldPlaceholders: map[string]registry.FieldPlaceholder{
			"setup_token": {PlaceholderShape: registry.PlaceholderShape{Prefix: "tok_oat01-", MinLength: 64}, OptIn: true},
		},
	}
}

const setupSecret = "tok_real_SETUPTOKENVALUE0123456789abcdefghijklmnop"

type observed struct {
	mu   sync.Mutex
	list []Observation
}

func (o *observed) add(ob Observation) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.list = append(o.list, ob)
}

func (o *observed) all() []Observation {
	o.mu.Lock()
	defer o.mu.Unlock()
	return append([]Observation(nil), o.list...)
}

func (o *observed) last(t *testing.T) Observation {
	t.Helper()
	all := o.all()
	require.NotEmpty(t, all)
	return all[len(all)-1]
}

func twoFieldHarness(t *testing.T, fields []string, opts ...option) (*harness, *observed) {
	t.Helper()
	obs := &observed{}
	opts = append([]option{func(_ *Config, req *OpenRequest) {
		req.Template = twoFieldTemplate()
		req.Fields = fields
		req.Observe = obs.add
	}}, opts...)
	h := newHarness(t, opts...)
	h.res.mu.Lock()
	h.res.vals["setup_token"] = setupSecret
	h.res.mu.Unlock()
	return h, obs
}

func newTestManager(t *testing.T) *Manager {
	t.Helper()
	m, err := NewManager(Config{Resolver: &staticResolver{}, Audit: &memAudit{}})
	require.NoError(t, err)
	t.Cleanup(m.Close)
	return m
}

func TestPerFieldShapes(t *testing.T) {
	m := newTestManager(t)
	s, err := m.Open(OpenRequest{Template: twoFieldTemplate(), Fields: []string{"secret_key", "setup_token"}})
	require.NoError(t, err)
	ph := s.Placeholders()
	require.Len(t, ph, 2)
	assert.True(t, strings.HasPrefix(ph["secret_key"], "sk_"))
	assert.GreaterOrEqual(t, len(ph["secret_key"]), 32)
	assert.True(t, strings.HasPrefix(ph["setup_token"], "tok_oat01-"))
	assert.GreaterOrEqual(t, len(ph["setup_token"]), 64)
}

func TestOptInFieldIsIssuedOnlyWhenRequested(t *testing.T) {
	m := newTestManager(t)

	s, err := m.Open(OpenRequest{Template: twoFieldTemplate()})
	require.NoError(t, err)
	assert.Equal(t, []string{"secret_key"}, keys(s.Placeholders()))

	s, err = m.Open(OpenRequest{Template: twoFieldTemplate(), Fields: []string{"setup_token"}})
	require.NoError(t, err)
	assert.Equal(t, []string{"setup_token"}, keys(s.Placeholders()))

	s, err = m.Open(OpenRequest{Template: twoFieldTemplate(), Fields: []string{"setup_token", "setup_token", "secret_key"}})
	require.NoError(t, err)
	assert.Equal(t, []string{"secret_key", "setup_token"}, keys(s.Placeholders()))
}

func TestFieldsRejectsUnknownAndEmptySelections(t *testing.T) {
	m := newTestManager(t)
	_, err := m.Open(OpenRequest{Template: twoFieldTemplate(), Fields: []string{"nope"}})
	assert.ErrorIs(t, err, ErrUnknownField)

	onlyOptIn := twoFieldTemplate()
	onlyOptIn.Slots = onlyOptIn.Slots[1:]
	_, err = m.Open(OpenRequest{Template: onlyOptIn})
	assert.ErrorIs(t, err, ErrNoBinding, "nothing but opt-in fields leaves nothing to issue")
}

func TestGuestCredentialWithoutAPlaceholderIsRefused(t *testing.T) {
	h, obs := twoFieldHarness(t, nil)
	c := h.client(false)
	for name, hdr := range map[string]map[string]string{
		"guessed bearer":   {"Authorization": "Bearer tok_oat01-guess"},
		"attacker api key": {"X-Api-Key": "sk_attacker0123456789abcdefghijklmnop"},
	} {
		resp, body := h.do(c, "GET", "https://api.stripe.com/v1/x", nil, hdr)
		assert.Equal(t, http.StatusForbidden, resp.StatusCode, name)
		assert.Contains(t, body, "egress_denied", name)
	}
	assert.Empty(t, h.up.requests(), "a credential the guest chose never reaches the upstream")
	assert.Equal(t, Observation{Host: "api.stripe.com", Authority: "api.stripe.com:443", Status: 403, Outcome: OutcomeRefused, Reason: "guest_credential"}, obs.last(t))
}

func TestOtherCredentialHeadersAreDroppedBesideAPlaceholder(t *testing.T) {
	h, _ := twoFieldHarness(t, nil)
	c := h.client(false)
	resp, _ := h.do(c, "GET", "https://api.stripe.com/v1/x", nil, map[string]string{
		"X-Api-Key": h.placeholder(), "Authorization": "Bearer tok_oat01-guess",
	})
	require.Equal(t, http.StatusOK, resp.StatusCode)
	seen := h.up.requests()
	require.Len(t, seen, 1)
	assert.Equal(t, realSecret, seen[0].Header.Get("X-Api-Key"))
	assert.Empty(t, seen[0].Header.Get("Authorization"))
}

func TestTwoCredentialsInOneHeaderAreRefused(t *testing.T) {
	h, obs := twoFieldHarness(t, nil)
	req, err := http.NewRequest("GET", "https://api.stripe.com/v1/x", nil)
	require.NoError(t, err)
	req.Header.Add("X-Api-Key", h.placeholder())
	req.Header.Add("X-Api-Key", "sk_attacker")
	resp, err := h.client(false).Do(req)
	require.NoError(t, err)
	_ = resp.Body.Close()
	assert.Equal(t, http.StatusForbidden, resp.StatusCode)
	assert.Empty(t, h.up.requests())
	assert.Equal(t, "multiple_credentials", obs.last(t).Reason)
}

func TestRequirePlaceholderRefusesUncredentialedRequests(t *testing.T) {
	h, obs := twoFieldHarness(t, nil, func(_ *Config, req *OpenRequest) { req.RequirePlaceholder = true })
	c := h.client(false)
	resp, _ := h.do(c, "GET", "https://api.stripe.com/v1/public", nil, nil)
	assert.Equal(t, http.StatusForbidden, resp.StatusCode)
	assert.Equal(t, "no_placeholder", obs.last(t).Reason)
	resp, _ = h.do(c, "GET", "https://api.stripe.com/v1/x", nil, map[string]string{"X-Api-Key": h.placeholder()})
	assert.Equal(t, http.StatusOK, resp.StatusCode)

	open, _ := twoFieldHarness(t, nil)
	resp, _ = open.do(open.client(false), "GET", "https://api.stripe.com/v1/public", nil, nil)
	assert.Equal(t, http.StatusOK, resp.StatusCode, "without the option a plain request still passes")
}

func TestSubstitutionCapIsSessionWideAcrossFields(t *testing.T) {
	h, obs := twoFieldHarness(t, []string{"secret_key", "setup_token"}, func(c *Config, _ *OpenRequest) {
		c.MaxSubstitutions = 3
		c.MaxUses = 100
	})
	c := h.client(false)
	ph := h.sess.Placeholders()
	byKey := map[string]string{"X-Api-Key": ph["secret_key"]}
	byToken := map[string]string{"Authorization": "Bearer " + ph["setup_token"]}

	for i, hdr := range []map[string]string{byKey, byToken, {"X-Api-Key": ph["secret_key"], "Authorization": "Bearer " + ph["setup_token"]}} {
		resp, _ := h.do(c, "GET", "https://api.stripe.com/v1/x", nil, hdr)
		require.Equal(t, http.StatusOK, resp.StatusCode, "request %d", i+1)
	}
	for _, hdr := range []map[string]string{byKey, byToken} {
		resp, body := h.do(c, "GET", "https://api.stripe.com/v1/x", nil, hdr)
		assert.Equal(t, http.StatusTooManyRequests, resp.StatusCode)
		assert.Contains(t, body, "placeholder_unavailable")
	}
	assert.Len(t, h.up.requests(), 3, "refused requests never reach the upstream")
	assert.Equal(t, Observation{Host: "api.stripe.com", Authority: "api.stripe.com:443", Status: 429, Outcome: OutcomeExhausted}, obs.last(t))

	resp, _ := h.do(c, "GET", "https://api.stripe.com/v1/public", nil, nil)
	assert.Equal(t, http.StatusOK, resp.StatusCode, "the cap bounds credential use, not traffic")
}

func TestNoSessionCapByDefault(t *testing.T) {
	h, _ := twoFieldHarness(t, []string{"secret_key"}, func(c *Config, _ *OpenRequest) { c.MaxUses = 1000 })
	c := h.client(false)
	for range 12 {
		resp, _ := h.do(c, "GET", "https://api.stripe.com/v1/x", nil, map[string]string{"X-Api-Key": h.sess.Placeholders()["secret_key"]})
		require.Equal(t, http.StatusOK, resp.StatusCode)
	}
}

func TestObserveOutcomes(t *testing.T) {
	t.Run("forwarded", func(t *testing.T) {
		h, obs := twoFieldHarness(t, nil)
		c := h.client(false)
		h.do(c, "GET", "https://api.stripe.com/v1/x", nil, map[string]string{"X-Api-Key": h.sess.Placeholders()["secret_key"]})
		assert.Equal(t, []Observation{{Host: "api.stripe.com", Authority: "api.stripe.com:443", Substituted: true, Status: 200, Outcome: OutcomeForwarded}}, obs.all())
		h.do(c, "GET", "https://api.stripe.com/v1/public", nil, nil)
		assert.Equal(t, Observation{Host: "api.stripe.com", Authority: "api.stripe.com:443", Status: 200, Outcome: OutcomeForwarded}, obs.last(t))
		assert.Len(t, obs.all(), 2, "one observation per request")
	})
	t.Run("refused", func(t *testing.T) {
		h, obs := twoFieldHarness(t, nil)
		req, _ := http.NewRequest("GET", "https://evil.example/steal", nil)
		if resp, err := h.client(false).Do(req); err == nil {
			_ = resp.Body.Close()
		}
		assert.Equal(t, Observation{Host: "evil.example", Status: 403, Outcome: OutcomeRefused, Reason: "not_bound"}, obs.last(t))
	})
	t.Run("plain http", func(t *testing.T) {
		h, obs := twoFieldHarness(t, nil)
		h.do(h.client(false), "GET", "http://api.stripe.com/v1/x", nil, nil)
		assert.Equal(t, Observation{Host: "api.stripe.com", Status: 403, Outcome: OutcomeRefused, Reason: "plain_http"}, obs.last(t))
	})
	t.Run("misuse", func(t *testing.T) {
		h, obs := twoFieldHarness(t, nil)
		h.do(h.client(false), "GET", "https://api.stripe.com/v1/"+h.sess.Placeholders()["secret_key"], nil, nil)
		assert.Equal(t, Observation{Host: "api.stripe.com", Authority: "api.stripe.com:443", Status: 403, Outcome: OutcomeMisuse, Reason: "path"}, obs.last(t))
		assert.Len(t, obs.all(), 1)
	})
	t.Run("canary", func(t *testing.T) {
		h, obs := twoFieldHarness(t, nil)
		h.do(h.client(false), "GET", "https://api.stripe.com/v1/x", nil, map[string]string{"X-Debug": canaryValue(h)})
		got := obs.last(t)
		assert.Equal(t, OutcomeCanary, got.Outcome)
		assert.Equal(t, 403, got.Status)
		assert.NotContains(t, got.Host+got.Reason, canaryValue(h))
		assert.Len(t, obs.all(), 1)
	})
	t.Run("upstream error", func(t *testing.T) {
		h, obs := twoFieldHarness(t, nil, func(c *Config, _ *OpenRequest) {
			c.Upstream.Dial = func(context.Context, string, string) (net.Conn, error) { return nil, errors.New("down") }
		})
		resp, _ := h.do(h.client(false), "GET", "https://api.stripe.com/v1/x", nil, map[string]string{"X-Api-Key": h.sess.Placeholders()["secret_key"]})
		assert.Equal(t, http.StatusBadGateway, resp.StatusCode)
		assert.Equal(t, Observation{Host: "api.stripe.com", Authority: "api.stripe.com:443", Substituted: true, Status: 502, Outcome: OutcomeUpstreamError}, obs.last(t))
	})
	t.Run("expired", func(t *testing.T) {
		h, obs := twoFieldHarness(t, nil)
		c := h.client(false)
		ph := h.sess.Placeholders()["secret_key"]
		resp, _ := h.do(c, "GET", "https://api.stripe.com/v1/x", nil, map[string]string{"X-Api-Key": ph})
		require.Equal(t, http.StatusOK, resp.StatusCode)
		h.sess.mu.Lock()
		h.sess.expires = time.Now().Add(-time.Second)
		h.sess.mu.Unlock()
		resp, _ = h.do(c, "GET", "https://api.stripe.com/v1/x", nil, map[string]string{"X-Api-Key": ph})
		assert.Equal(t, http.StatusForbidden, resp.StatusCode)
		assert.Equal(t, Observation{Host: "api.stripe.com", Authority: "api.stripe.com:443", Status: 403, Outcome: OutcomeExpired}, obs.last(t))
	})
}

func TestSNIMismatchIsObserved(t *testing.T) {
	h, obs := twoFieldHarness(t, nil)
	conn, err := h.dialProxy()
	require.NoError(t, err)
	defer func() { _ = conn.Close() }()
	_, err = conn.Write([]byte("CONNECT api.stripe.com:443 HTTP/1.1\r\nHost: api.stripe.com:443\r\n\r\n"))
	require.NoError(t, err)
	buf := make([]byte, 64)
	_, err = conn.Read(buf)
	require.NoError(t, err)
	tlsHandshakeWithSNI(t, conn, "other.example")
	require.Eventually(t, func() bool { return len(obs.all()) > 0 }, 5*time.Second, 10*time.Millisecond)
	assert.Equal(t, Observation{Host: "api.stripe.com", Authority: "api.stripe.com:443", Outcome: OutcomeRefused, Reason: "sni_mismatch"}, obs.last(t))
}

func TestAnthropicApiKeyConnectionIssuesNoSetupTokenPlaceholder(t *testing.T) {
	data, err := providers.EmbeddedFS.ReadFile("saas/ai/anthropic.yaml")
	require.NoError(t, err)
	var tmpl registry.ConnectionTemplate
	require.NoError(t, yaml.Unmarshal(data, &tmpl))
	m := newTestManager(t)

	s, err := m.Open(OpenRequest{Template: tmpl})
	require.NoError(t, err)
	assert.Equal(t, []string{"api_key"}, keys(s.Placeholders()))
	assert.True(t, strings.HasPrefix(s.Placeholders()["api_key"], "sk"+"-ant-api03-"))

	s, err = m.Open(OpenRequest{Template: tmpl, Fields: []string{"oauth_token"}})
	require.NoError(t, err)
	tok := s.Placeholders()["oauth_token"]
	assert.True(t, strings.HasPrefix(tok, "sk"+"-ant-oat01-"))
	assert.GreaterOrEqual(t, len(tok), 108)
	assert.True(t, s.Binds("api.anthropic.com:443"))
}

func keys(m map[string]string) []string { return slices.Sorted(maps.Keys(m)) }

func tlsHandshakeWithSNI(t *testing.T, conn net.Conn, name string) {
	t.Helper()
	tc := tls.Client(conn, &tls.Config{ServerName: name, InsecureSkipVerify: true}) //nolint:gosec // the handshake is expected to fail
	require.Error(t, tc.Handshake())
}

func TestSubstitutionCapIsSharedByEverySessionOfAManager(t *testing.T) {
	m, err := NewManager(Config{Resolver: &staticResolver{}, Audit: &memAudit{}, MaxSubstitutions: 3, MaxUses: 100})
	require.NoError(t, err)
	t.Cleanup(m.Close)
	a, err := m.Open(OpenRequest{Template: twoFieldTemplate()})
	require.NoError(t, err)
	b, err := m.Open(OpenRequest{Template: twoFieldTemplate()})
	require.NoError(t, err)

	require.NoError(t, a.consume(a.entries))
	require.NoError(t, b.consume(b.entries))
	require.NoError(t, a.consume(a.entries))
	assert.ErrorIs(t, b.consume(b.entries), errExhausted)
	assert.ErrorIs(t, a.consume(a.entries), errExhausted)
	assert.EqualValues(t, 3, m.subs.Load(), "a refused request is not counted")
}

type brokenReader struct {
	chunks []string
	err    error
}

func (r *brokenReader) Read(p []byte) (int, error) {
	if len(r.chunks) == 0 {
		return 0, r.err
	}
	n := copy(p, r.chunks[0])
	r.chunks = r.chunks[1:]
	return n, nil
}

func TestSwapReaderDropsTheHeldTailOnAReadError(t *testing.T) {
	real := "REALSECRETVALUE"
	for name, tc := range map[string]struct {
		err  error
		want string
	}{
		"broken stream": {errors.New("reset"), "hello "},
		"clean end":     {io.EOF, "hello REALSE"},
	} {
		sr := newSwapReader(&brokenReader{chunks: []string{"hello ", "REALSE"}, err: tc.err}, []swap{{old: []byte(real), new: []byte("PH")}})
		got, err := io.ReadAll(sr)
		assert.Equal(t, tc.want, string(got), name)
		if tc.err != io.EOF {
			assert.Error(t, err)
		}
	}
}
