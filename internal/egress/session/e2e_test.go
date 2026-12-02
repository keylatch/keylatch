//go:build !windows

package session_test

import (
	"bufio"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keylatch/keylatch/internal/audit"
	"github.com/keylatch/keylatch/internal/egress/session"
)

func b64(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }

const tokenVar = "CLAUDE_CODE_OAUTH_TOKEN"

func TestSocketIsPrivateAndInfoCarriesNoCredential(t *testing.T) {
	r := newRig(t, rigOptions{})
	for _, p := range []string{r.listen, r.control} {
		fi, err := os.Stat(p)
		require.NoError(t, err)
		assert.Equal(t, os.FileMode(0o600), fi.Mode().Perm(), p)
	}
	ph := r.info.Env[tokenVar]
	assert.True(t, strings.HasPrefix(ph, "sk"+"-ant-oat01-"), ph)
	assert.GreaterOrEqual(t, len(ph), 108)
	assert.NotContains(t, r.info.Env, "ANTHROPIC_API_KEY", "an opt-in field is the only one issued")
	assert.Len(t, r.info.Env, 2, "the placeholder and the decoy")
	assert.Equal(t, []string{"api.anthropic.com:443"}, r.info.Intercept)
	assert.Contains(t, r.info.CAPEM, "BEGIN CERTIFICATE")
	b, _ := json.Marshal(r.info)
	assert.NotContains(t, string(b), realToken)
	assert.WithinDuration(t, time.Now().Add(2*time.Hour), r.info.ExpiresAt, time.Minute)
}

func TestPlaceholderIsSwappedAndTheEchoIsMasked(t *testing.T) {
	r := newRig(t, rigOptions{})
	ph := r.info.Env[tokenVar]
	g := r.dial()
	require.Equal(t, http.StatusOK, g.connect("api.anthropic.com:443"))
	s := g.secure("api.anthropic.com", r.sessionPool())

	resp, body := s.do(http.MethodPost, "/v1/messages", map[string]string{"Authorization": "Bearer " + ph, "X-Keylatch-Probe": "1", "Proxy-Authorization": "x"})
	require.Equal(t, http.StatusOK, resp.StatusCode, body)

	seen := r.up.requests()
	require.Len(t, seen, 1)
	assert.Equal(t, "Bearer "+realToken, seen[0].Get("Authorization"), "the upstream gets the file's token")
	assert.Empty(t, seen[0].Get("X-Keylatch-Probe"))
	assert.Empty(t, seen[0].Get("Proxy-Authorization"))

	all := resp.Header.Get("X-Echo") + body
	assert.NotContains(t, all, realToken)
	assert.NotContains(t, all, b64(realToken))
	assert.Contains(t, all, ph, "the raw echo comes back as the placeholder")
	assert.NotContains(t, all, "RRRRRRRRRRRR")

	st := r.stats()
	assert.EqualValues(t, 1, st.Totals.Substitutions)
	assert.EqualValues(t, 1, st.Totals.Requests)
	assert.EqualValues(t, 1, st.Totals.Intercepted)
	require.Len(t, st.Hosts, 1)
	assert.Equal(t, "api.anthropic.com:443", st.Hosts[0].Host)
	assert.Equal(t, "intercept", st.Hosts[0].Mode)
	assert.EqualValues(t, 1, st.Hosts[0].Substitutions)
	assert.Positive(t, st.Hosts[0].BytesIn)
	assert.Positive(t, st.Hosts[0].BytesOut)
}

func TestAllowlistedHostGetsAnOpaqueTunnel(t *testing.T) {
	r := newRig(t, rigOptions{})
	g := r.dial()
	require.Equal(t, http.StatusOK, g.connect("registry.test:0443"), "a padded port is normalised")
	s := g.secure("registry.test", r.up.pool)
	resp, body := s.get("/pkg", map[string]string{"Authorization": "Bearer " + r.info.Env[tokenVar]})
	require.Equal(t, http.StatusOK, resp.StatusCode)
	assert.Contains(t, body, r.info.Env[tokenVar], "an opaque tunnel never substitutes")
	assert.NotContains(t, body, realToken)

	st := r.stats()
	assert.EqualValues(t, 1, st.Totals.Tunnels)
	require.Len(t, st.Hosts, 1)
	assert.Equal(t, "registry.test:443", st.Hosts[0].Host)
	assert.Equal(t, "tunnel", st.Hosts[0].Mode)
	assert.Positive(t, st.Hosts[0].BytesIn)
	assert.Positive(t, st.Totals.BytesOut)
}

func TestUnlistedHostsAndPlainHTTPAreDenied(t *testing.T) {
	r := newRig(t, rigOptions{})
	assert.Equal(t, http.StatusForbidden, r.dial().connect("evil.test:443"))
	assert.Equal(t, http.StatusForbidden, r.dial().connect("10.0.0.1:443"), "an address literal is not on the list")
	assert.Equal(t, http.StatusBadRequest, r.dial().connect("exa_mple.test:443"))
	assert.Equal(t, http.StatusForbidden, r.dial().connect("registry.test:8443"), "the port is part of the entry")

	g := r.dial()
	_, err := io.WriteString(g.conn, "GET http://registry.test/ HTTP/1.1\r\nHost: registry.test\r\n\r\n")
	require.NoError(t, err)
	resp, err := http.ReadResponse(g.br, nil)
	require.NoError(t, err)
	body, _ := io.ReadAll(resp.Body)
	assert.Equal(t, http.StatusForbidden, resp.StatusCode)
	assert.Contains(t, string(body), "plain_http")

	st := r.stats()
	reasons := map[string][]string{}
	for _, d := range st.Denied {
		reasons[d.Reason] = append(reasons[d.Reason], d.Host)
	}
	assert.ElementsMatch(t, []string{"evil.test", "registry.test"}, reasons["not_allowed"])
	assert.Equal(t, []string{"10.0.0.1"}, reasons["ip_literal"])
	assert.Equal(t, []string{"registry.test"}, reasons["plain_http"])
	assert.Equal(t, []string{"exa_mple.test:443"}, reasons["bad_host"])
	assert.EqualValues(t, 5, st.Totals.Denied)
	assert.Zero(t, st.Totals.Allowed)

	denied := r.audit.byAction(audit.ActionEgressDenied)
	assert.Len(t, denied, 5)
	for _, e := range denied {
		assert.NotEmpty(t, e.Extra["reason"])
	}
}

func TestSetPolicyClosesOpenTunnelsAndInterceptions(t *testing.T) {
	r := newRig(t, rigOptions{})
	tunnel := r.dial()
	require.Equal(t, http.StatusOK, tunnel.connect("registry.test:443"))
	ts := tunnel.secure("registry.test", r.up.pool)
	_, _ = ts.get("/", nil)

	intercept := r.dial()
	require.Equal(t, http.StatusOK, intercept.connect("api.anthropic.com:443"))
	is := intercept.secure("api.anthropic.com", r.sessionPool())
	_, _ = is.do(http.MethodPost, "/v1/messages", map[string]string{"Authorization": "Bearer " + r.info.Env[tokenVar]})

	require.Eventually(t, func() bool { return r.up.open.Load() == 2 }, 2*time.Second, 10*time.Millisecond, "a tunnel and a pooled upstream connection")

	allow := []string{"other.test"}
	resp := r.call(session.Request{Method: session.MethodSetPolicy, Allow: &allow})
	var reply session.PolicyChangeReply
	require.NoError(t, resp.Decode(&reply))
	assert.Equal(t, 2, reply.Version)
	assert.Equal(t, 2, reply.Closed)
	assert.Equal(t, []string{"other.test"}, reply.Added)
	assert.Equal(t, []string{"api.anthropic.com", "registry.test"}, reply.Removed)

	for name, c := range map[string]net.Conn{"tunnel": ts.conn, "interception": is.conn} {
		_ = c.SetReadDeadline(time.Now().Add(time.Second))
		_, err := c.Read(make([]byte, 1))
		require.Error(t, err, name)
		var ne net.Error
		assert.False(t, errors.As(err, &ne) && ne.Timeout(), "%s was not closed within a second: %v", name, err)
	}
	assert.Eventually(t, func() bool { return r.up.open.Load() == 0 }, 2*time.Second, 10*time.Millisecond, "the upstream sides close with the guest sides")
	assert.Equal(t, http.StatusForbidden, r.dial().connect("registry.test:443"), "a new CONNECT meets the new list")
	assert.Equal(t, http.StatusOK, r.dial().connect("other.test:443"))

	st := r.stats()
	assert.Equal(t, 2, st.PolicyVersion)
	assert.EqualValues(t, 2, st.Totals.ClosedByPolicy)
	require.Len(t, st.PolicyChanges, 1)
	assert.Equal(t, []string{"other.test"}, st.PolicyChanges[0].Allow)
	assert.Equal(t, 2, st.PolicyChanges[0].Closed)

	changes := r.audit.byAction(audit.ActionEgressPolicy)
	require.Len(t, changes, 1)
	assert.EqualValues(t, 2, changes[0].Extra["closed"])
	assert.EqualValues(t, 2, changes[0].Extra["version"])

	var view session.PolicyView
	require.NoError(t, r.call(session.Request{Method: session.MethodPolicy}).Decode(&view))
	assert.Equal(t, []string{"other.test"}, view.Allow)
	assert.Empty(t, view.Intercept, "the bound host left the list")
	assert.False(t, view.PlainHTTP)
	assert.Contains(t, view.BlockedRanges, "10.0.0.0/8")
}

func TestTTLExpiryEndsEverything(t *testing.T) {
	r := newRig(t, rigOptions{ttl: 600 * time.Millisecond})
	g := r.dial()
	require.Equal(t, http.StatusOK, g.connect("registry.test:443"))
	s := g.secure("registry.test", r.up.pool)
	_, _ = s.get("/", nil)

	var final session.Stats
	select {
	case final = <-r.done:
		r.done <- final
	case <-time.After(5 * time.Second):
		t.Fatal("the session did not expire")
	}
	assert.Equal(t, session.StateExpired, final.State)
	require.NotNil(t, final.ClosedAt)
	assert.Eventually(t, func() bool { return r.up.open.Load() == 0 }, 2*time.Second, 10*time.Millisecond, "the upstream connection closes at expiry")
	_ = s.conn.SetReadDeadline(time.Now().Add(time.Second))
	_, err := s.conn.Read(make([]byte, 1))
	assert.Error(t, err)
	_, err = net.Dial("unix", r.listen)
	assert.Error(t, err, "the listener is gone")
	_, err = os.Stat(r.listen)
	assert.True(t, os.IsNotExist(err))
	_, err = os.Stat(r.control)
	assert.True(t, os.IsNotExist(err))

	sessions := r.audit.byAction(audit.ActionEgressSession)
	require.NotEmpty(t, sessions)
	assert.Equal(t, "expired", sessions[len(sessions)-1].Extra["reason"])
}

func TestSubstitutionCapStopsCredentialUseNotTunnels(t *testing.T) {
	r := newRig(t, rigOptions{maxSubs: 2})
	ph := r.info.Env[tokenVar]
	g := r.dial()
	require.Equal(t, http.StatusOK, g.connect("api.anthropic.com:443"))
	s := g.secure("api.anthropic.com", r.sessionPool())
	hdr := map[string]string{"Authorization": "Bearer " + ph}
	for range 2 {
		resp, _ := s.do(http.MethodPost, "/v1/messages", hdr)
		require.Equal(t, http.StatusOK, resp.StatusCode)
	}
	resp, body := s.do(http.MethodPost, "/v1/messages", hdr)
	assert.Equal(t, http.StatusTooManyRequests, resp.StatusCode)
	assert.Contains(t, body, "placeholder_unavailable")
	assert.Len(t, r.up.requests(), 2)

	tunnel := r.dial()
	require.Equal(t, http.StatusOK, tunnel.connect("registry.test:443"))
	resp, _ = tunnel.secure("registry.test", r.up.pool).get("/", nil)
	assert.Equal(t, http.StatusOK, resp.StatusCode, "the cap bounds credential use, not traffic")

	st := r.stats()
	assert.True(t, st.Totals.CapReached)
	assert.EqualValues(t, 2, st.Totals.Substitutions)
	assert.Equal(t, 2, st.Totals.MaxSubstitutions)
	var capEvents int
	for _, e := range r.audit.byAction(audit.ActionEgressSession) {
		if e.Extra["reason"] == "cap_reached" {
			capEvents++
		}
	}
	assert.Equal(t, 1, capEvents)
	again := r.dial()
	require.Equal(t, http.StatusOK, again.connect("api.anthropic.com:443"))
	resp, _ = again.secure("api.anthropic.com", r.sessionPool()).do(http.MethodPost, "/v1/messages", hdr)
	assert.Equal(t, http.StatusTooManyRequests, resp.StatusCode)
	capEvents = 0
	for _, e := range r.audit.byAction(audit.ActionEgressSession) {
		if e.Extra["reason"] == "cap_reached" {
			capEvents++
		}
	}
	assert.Equal(t, 1, capEvents, "audited once")
}

func TestMisplacedPlaceholderSuspendsTheSession(t *testing.T) {
	r := newRig(t, rigOptions{})
	g := r.dial()
	require.Equal(t, http.StatusOK, g.connect("api.anthropic.com:443"))
	s := g.secure("api.anthropic.com", r.sessionPool())
	resp, _ := s.get("/", map[string]string{"X-Stash": r.info.Env[tokenVar]})
	assert.Equal(t, http.StatusForbidden, resp.StatusCode)

	select {
	case final := <-r.done:
		r.done <- final
		assert.Equal(t, session.StateSuspended, final.State)
	case <-time.After(5 * time.Second):
		t.Fatal("the session was not suspended")
	}
	assert.Empty(t, r.up.requests())
	sessions := r.audit.byAction(audit.ActionEgressSession)
	assert.Equal(t, "suspended", sessions[len(sessions)-1].Extra["reason"])
}

func TestDecoyInConnectTargetSuspendsTheSession(t *testing.T) {
	r := newRig(t, rigOptions{})
	var decoy string
	for k, v := range r.info.Env {
		if k != tokenVar {
			decoy = v
		}
	}
	require.NotEmpty(t, decoy)
	assert.Equal(t, http.StatusForbidden, r.dial().connect(decoy+".test:443"))
	select {
	case final := <-r.done:
		r.done <- final
		assert.Equal(t, session.StateSuspended, final.State)
		b, _ := json.Marshal(final)
		assert.NotContains(t, string(b), decoy)
	case <-time.After(5 * time.Second):
		t.Fatal("the session was not suspended")
	}
	assert.NotContains(t, r.audit.json(), decoy)
}

func TestStatsDocumentShapeAndNoSecrets(t *testing.T) {
	r := newRig(t, rigOptions{})
	ph := r.info.Env[tokenVar]
	g := r.dial()
	require.Equal(t, http.StatusOK, g.connect("api.anthropic.com:443"))
	_, _ = g.secure("api.anthropic.com", r.sessionPool()).do(http.MethodPost, "/v1/messages", map[string]string{"Authorization": "Bearer " + ph})
	assert.Equal(t, http.StatusBadRequest, r.dial().connect(ph+".test:443"), "a placeholder in a host name is refused")
	assert.Equal(t, http.StatusForbidden, r.dial().connect("evil.test:443"))

	final := r.srv.Close("done")
	st := final
	assert.Equal(t, session.StateClosed, st.State)
	assert.Equal(t, "done", final.CloseReason)

	doc, err := json.Marshal(st)
	require.NoError(t, err)
	var m map[string]any
	require.NoError(t, json.Unmarshal(doc, &m))
	assert.Equal(t, "keylatch.egress.session/v1", m["schema"])
	for _, k := range []string{"session", "state", "opened_at", "expires_at", "closed_at", "policy_version", "totals", "hosts", "denied", "policy_changes"} {
		assert.Contains(t, m, k)
	}
	totals := m["totals"].(map[string]any)
	for _, k := range []string{"connections", "allowed", "denied", "intercepted", "tunnels", "requests", "substitutions", "max_substitutions", "bytes_in", "bytes_out", "closed_by_policy"} {
		assert.Contains(t, totals, k)
	}
	host := m["hosts"].([]any)[0].(map[string]any)
	for _, k := range []string{"host", "mode", "connections", "requests", "substitutions", "bytes_in", "bytes_out", "closed_by_policy"} {
		assert.Contains(t, host, k)
	}
	denied := m["denied"].([]any)[0].(map[string]any)
	for _, k := range []string{"host", "reason", "count", "last_at"} {
		assert.Contains(t, denied, k)
	}

	var decoys []string
	for k, v := range r.info.Env {
		if k != tokenVar {
			decoys = append(decoys, v)
		}
	}
	for _, secret := range append(decoys, ph, realToken, b64(realToken)) {
		assert.NotContains(t, string(doc), secret)
		assert.NotContains(t, r.audit.json(), secret)
	}
}

func TestControlProtocol(t *testing.T) {
	r := newRig(t, rigOptions{})
	var check session.CheckReply
	require.NoError(t, r.call(session.Request{Method: session.MethodCheck, Host: "api.anthropic.com", Resolve: true}).Decode(&check))
	assert.Equal(t, "intercept", check.Decision)
	assert.Equal(t, []string{"127.0.0.1"}, check.Addresses)
	assert.Empty(t, check.Blocked)

	require.NoError(t, r.call(session.Request{Method: session.MethodCheck, Host: "REGISTRY.test.:0443"}).Decode(&check))
	assert.Equal(t, "tunnel", check.Decision)
	assert.Equal(t, "registry.test", check.Host)

	require.NoError(t, r.call(session.Request{Method: session.MethodCheck, Host: "evil.test"}).Decode(&check))
	assert.Equal(t, "deny", check.Decision)
	assert.Equal(t, "not_allowed", check.Reason)
	require.NoError(t, r.call(session.Request{Method: session.MethodCheck, Host: "a b"}).Decode(&check))
	assert.Equal(t, "bad_host", check.Reason)

	for _, tc := range []struct {
		req  session.Request
		code string
	}{
		{session.Request{Method: "nope"}, session.CodeUnknownMethod},
		{session.Request{Method: session.MethodStats, Session: "other"}, session.CodeSessionMismatch},
		{session.Request{Method: session.MethodCheck}, session.CodeBadRequest},
		{session.Request{Method: session.MethodSetPolicy}, session.CodeBadRequest},
		{session.Request{Method: session.MethodSetPolicy, Allow: &[]string{"*"}}, session.CodeInvalidPolicy},
		{session.Request{Method: session.MethodSetPolicy, Allow: &[]string{"*.com"}}, session.CodeInvalidPolicy},
	} {
		resp, err := session.Call(t.Context(), r.control, tc.req)
		require.Error(t, err)
		assert.Equal(t, tc.code, resp.Error, tc.req.Method)
	}
	resp, err := session.Call(t.Context(), r.control, session.Request{Method: session.MethodStats, Session: r.info.Session})
	require.NoError(t, err)
	assert.True(t, resp.OK)
}

func TestControlRejectsMalformedAndOversizedRequests(t *testing.T) {
	r := newRig(t, rigOptions{})
	c, err := net.Dial("unix", r.control)
	require.NoError(t, err)
	defer func() { _ = c.Close() }()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	read := func() map[string]any {
		var m map[string]any
		dec := json.NewDecoder(c)
		require.NoError(t, dec.Decode(&m))
		return m
	}
	_, _ = io.WriteString(c, "{not json\n")
	assert.Equal(t, session.CodeBadRequest, read()["error"])
	_, _ = io.WriteString(c, `{"method":"stats","extra":1}`+"\n")
	assert.Equal(t, session.CodeBadRequest, read()["error"], "unknown fields are refused")
	_, _ = io.WriteString(c, `{"method":"stats"}`+"\n")
	assert.Equal(t, true, read()["ok"], "several requests share a connection")
	_, _ = io.WriteString(c, `{"method":"check","host":"`+strings.Repeat("a", 70<<10)+`"}`+"\n")
	assert.Equal(t, session.CodeBadRequest, read()["error"])
}

func TestCloseReturnsFinalStatsAndEndsServe(t *testing.T) {
	r := newRig(t, rigOptions{})
	var st session.Stats
	require.NoError(t, r.call(session.Request{Method: session.MethodClose, Reason: "job finished"}).Decode(&st))
	assert.Equal(t, session.StateClosed, st.State)
	assert.Equal(t, "job finished", st.CloseReason)
	select {
	case final := <-r.done:
		r.done <- final
		assert.Equal(t, session.StateClosed, final.State)
	case <-time.After(5 * time.Second):
		t.Fatal("Serve did not return")
	}
	_, err := session.Call(t.Context(), r.control, session.Request{Method: session.MethodStats})
	assert.Error(t, err, "the control socket is gone")
}

func TestMalformedRequestLinesAreRefused(t *testing.T) {
	r := newRig(t, rigOptions{})
	for _, line := range []string{"garbage\r\n", "CONNECT registry.test:443 SPDY/3\r\n\r\n", strings.Repeat("A", 9<<10) + "\r\n"} {
		g := r.dial()
		_, _ = io.WriteString(g.conn, line)
		resp, err := http.ReadResponse(g.br, nil)
		require.NoError(t, err)
		assert.Equal(t, http.StatusBadRequest, resp.StatusCode, line[:min(len(line), 20)])
	}
}

func TestSubstitutionCapIsSharedAcrossProviders(t *testing.T) {
	r := newRig(t, rigOptions{maxSubs: 2, openai: true})
	hdr := func(ph string) map[string]string { return map[string]string{"Authorization": "Bearer " + ph} }
	g := r.dial()
	require.Equal(t, http.StatusOK, g.connect("api.anthropic.com:443"))
	resp, _ := g.secure("api.anthropic.com", r.sessionPool()).do(http.MethodPost, "/v1/messages", hdr(r.info.Env[tokenVar]))
	require.Equal(t, http.StatusOK, resp.StatusCode)

	o := r.dial()
	require.Equal(t, http.StatusOK, o.connect("api.openai.com:443"))
	os := o.secure("api.openai.com", r.sessionPool())
	resp, _ = os.get("/", hdr(r.info.Env["OPENAI_API_KEY"]))
	require.Equal(t, http.StatusOK, resp.StatusCode)

	resp, _ = os.get("/", hdr(r.info.Env["OPENAI_API_KEY"]))
	assert.Equal(t, http.StatusTooManyRequests, resp.StatusCode, "two providers share one cap")
	a := r.dial()
	require.Equal(t, http.StatusOK, a.connect("api.anthropic.com:443"))
	resp, _ = a.secure("api.anthropic.com", r.sessionPool()).do(http.MethodPost, "/v1/messages", hdr(r.info.Env[tokenVar]))
	assert.Equal(t, http.StatusTooManyRequests, resp.StatusCode)

	st := r.stats()
	assert.EqualValues(t, 2, st.Totals.Substitutions)
	assert.True(t, st.Totals.CapReached)
}

func TestRepeatedDenialsAreAuditedOnceAndCounted(t *testing.T) {
	r := newRig(t, rigOptions{})
	for range 5 {
		assert.Equal(t, http.StatusForbidden, r.dial().connect("evil.test:443"))
	}
	assert.Equal(t, http.StatusForbidden, r.dial().connect("other-evil.test:443"))
	assert.Len(t, r.audit.byAction(audit.ActionEgressDenied), 2, "one event per host and reason")
	st := r.stats()
	counts := map[string]int64{}
	for _, d := range st.Denied {
		counts[d.Host] = d.Count
	}
	assert.EqualValues(t, 5, counts["evil.test"])
	assert.EqualValues(t, 1, counts["other-evil.test"])
	assert.EqualValues(t, 6, st.Totals.Denied)
}

func TestConnectsRacingASetPolicyEndUpClosedOrRefused(t *testing.T) {
	r := newRig(t, rigOptions{})
	var (
		mu   sync.Mutex
		held []net.Conn
		stop = make(chan struct{})
		wg   sync.WaitGroup
	)
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
				c, err := net.Dial("unix", r.listen)
				if err != nil {
					return
				}
				_, _ = io.WriteString(c, "CONNECT registry.test:443 HTTP/1.1\r\nHost: registry.test:443\r\n\r\n")
				br := bufio.NewReader(c)
				_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
				resp, err := http.ReadResponse(br, nil)
				if err != nil || resp.StatusCode != http.StatusOK {
					_ = c.Close()
					continue
				}
				_ = c.SetReadDeadline(time.Time{})
				mu.Lock()
				held = append(held, c)
				mu.Unlock()
			}
		}()
	}
	time.Sleep(100 * time.Millisecond)
	allow := []string{"other.test"}
	r.call(session.Request{Method: session.MethodSetPolicy, Allow: &allow})
	time.Sleep(100 * time.Millisecond)
	close(stop)
	wg.Wait()

	mu.Lock()
	defer mu.Unlock()
	require.NotEmpty(t, held, "some tunnels opened before the switch")
	for i, c := range held {
		_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
		_, err := c.Read(make([]byte, 1))
		var ne net.Error
		assert.False(t, errors.As(err, &ne) && ne.Timeout(), "tunnel %d outlived the switch", i)
		_ = c.Close()
	}
}

func TestSetPolicyIsRefusedWhenItCannotBeAudited(t *testing.T) {
	fa := &fakeAudit{}
	r := newRig(t, rigOptions{audit: fa})
	g := r.dial()
	require.Equal(t, http.StatusOK, g.connect("registry.test:443"))
	s := g.secure("registry.test", r.up.pool)

	fa.failing(audit.ActionEgressPolicy)
	allow := []string{"other.test"}
	_, err := session.Call(t.Context(), r.control, session.Request{Method: session.MethodSetPolicy, Allow: &allow})
	require.Error(t, err)

	var view session.PolicyView
	require.NoError(t, r.call(session.Request{Method: session.MethodPolicy}).Decode(&view))
	assert.Equal(t, 1, view.Version)
	assert.NotContains(t, view.Allow, "other.test")
	resp, _ := s.get("/", nil)
	assert.Equal(t, http.StatusOK, resp.StatusCode, "the open tunnel was not closed")
	assert.Equal(t, http.StatusForbidden, r.dial().connect("other.test:443"), "a host the refused change would add is never admitted")
	assert.Empty(t, r.stats().PolicyChanges)
}

func TestBoundHostRefusesCredentialsTheGuestChose(t *testing.T) {
	r := newRig(t, rigOptions{})
	ph := r.info.Env[tokenVar]
	fresh := func() *secured {
		g := r.dial()
		require.Equal(t, http.StatusOK, g.connect("api.anthropic.com:443"))
		return g.secure("api.anthropic.com", r.sessionPool())
	}

	attacker := "sk" + "-ant-api03-" + strings.Repeat("A", 60)
	resp, body := fresh().do(http.MethodPost, "/v1/messages", map[string]string{"X-Api-Key": attacker})
	assert.Equal(t, http.StatusForbidden, resp.StatusCode, body)
	resp, _ = fresh().do(http.MethodPost, "/v1/messages", nil)
	assert.Equal(t, http.StatusForbidden, resp.StatusCode, "no placeholder, no request")
	assert.Empty(t, r.up.requests(), "nothing the guest chose reaches the upstream")

	resp, _ = fresh().do(http.MethodPost, "/v1/messages", map[string]string{"Authorization": "Bearer " + ph, "X-Api-Key": attacker})
	require.Equal(t, http.StatusOK, resp.StatusCode)
	seen := r.up.requests()
	require.Len(t, seen, 1)
	assert.Equal(t, "Bearer "+realToken, seen[0].Get("Authorization"))
	assert.Empty(t, seen[0].Get("X-Api-Key"), "the other credential header is dropped")

	reasons := map[string]bool{}
	for _, d := range r.stats().Denied {
		reasons[d.Reason] = true
	}
	assert.True(t, reasons["guest_credential"])
	assert.True(t, reasons["no_placeholder"])
}

func TestRouteOutsideTheAllowlistIsRefusedOverTheSocket(t *testing.T) {
	r := newRig(t, rigOptions{maxSubs: 2})
	hdr := map[string]string{"Authorization": "Bearer " + r.info.Env[tokenVar]}
	fresh := func() *secured {
		g := r.dial()
		require.Equal(t, http.StatusOK, g.connect("api.anthropic.com:443"))
		return g.secure("api.anthropic.com", r.sessionPool())
	}

	for _, tc := range []struct{ method, path string }{
		{http.MethodGet, "/v1/organizations/org/api_keys"},
		{http.MethodPost, "/v1/oauth/token"},
		{http.MethodPost, "/v1/messages/../organizations/o/api_keys"},
		{http.MethodPost, "/v1/messages/%2e%2e/oauth/token"},
		{http.MethodGet, "/v1/messages"},
	} {
		resp, body := fresh().do(tc.method, tc.path, hdr)
		assert.Equal(t, http.StatusForbidden, resp.StatusCode, tc.path)
		assert.Contains(t, body, "route_not_allowed", tc.path)
		assert.NotContains(t, body, realToken)
	}
	assert.Empty(t, r.up.requests(), "the upstream is never contacted")
	assert.Zero(t, r.stats().Totals.Substitutions)

	for _, p := range []struct{ method, path string }{{http.MethodPost, "/v1/messages/count_tokens"}, {http.MethodGet, "/v1/models/claude-x"}} {
		resp, _ := fresh().do(p.method, p.path, hdr)
		assert.Equal(t, http.StatusOK, resp.StatusCode, p.path)
	}
	assert.Len(t, r.up.requests(), 2, "refusals did not use the substitution cap")
	assert.NotEmpty(t, r.audit.byAction(audit.ActionEgressDenied))
}
