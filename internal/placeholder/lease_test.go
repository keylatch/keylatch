package placeholder

import (
	"net/http"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keylatch/keylatch/internal/audit"
)

func leased(t *testing.T, lease, ceiling time.Duration) (*Manager, *Session) {
	t.Helper()
	mgr, err := NewManager(Config{Resolver: &staticResolver{}, Audit: &memAudit{}, Lease: lease, MaxLifetime: ceiling})
	require.NoError(t, err)
	t.Cleanup(mgr.Close)
	sess, err := mgr.Open(OpenRequest{Template: stripeTemplate()})
	require.NoError(t, err)
	return mgr, sess
}

func TestLeasedSessionExpiresWithoutRenewal(t *testing.T) {
	mgr, sess := leased(t, 150*time.Millisecond, 0)
	assert.Equal(t, 150*time.Millisecond, sess.Lease())
	assert.LessOrEqual(t, sess.TTL(), 150*time.Millisecond)
	require.Eventually(t, func() bool { _, ok := mgr.Get(sess.ID()); return !ok }, 5*time.Second, 5*time.Millisecond)
	assert.False(t, sess.Renew(), "an expired session is not revived")
}

func TestRenewExtendsTheExpiry(t *testing.T) {
	_, sess := leased(t, time.Hour, 0)
	sess.mu.Lock()
	sess.expires = time.Now().Add(time.Minute)
	sess.mu.Unlock()
	require.Less(t, sess.TTL(), 2*time.Minute)

	require.True(t, sess.Renew())
	assert.Greater(t, sess.TTL(), 59*time.Minute)
	assert.LessOrEqual(t, sess.TTL(), time.Hour)
}

func TestRenewedSessionOutlivesItsFirstLease(t *testing.T) {
	mgr, sess := leased(t, time.Second, 0)
	time.Sleep(600 * time.Millisecond)
	require.True(t, sess.Renew())
	time.Sleep(600 * time.Millisecond) // past the first lease, inside the renewed one
	_, ok := mgr.Get(sess.ID())
	require.True(t, ok, "the timer follows the renewed expiry")
	require.NoError(t, sess.consume(nil), "so does the expiry check of a request")

	require.Eventually(t, func() bool { _, ok := mgr.Get(sess.ID()); return !ok }, 5*time.Second, 10*time.Millisecond)
	assert.Error(t, sess.consume(nil))
}

func TestRenewalNeverPassesTheCeiling(t *testing.T) {
	_, sess := leased(t, time.Hour, 2*time.Hour)
	sess.mu.Lock()
	sess.expires, sess.ceiling = time.Now().Add(10*time.Minute), time.Now().Add(30*time.Minute)
	sess.mu.Unlock()
	require.True(t, sess.Renew())
	assert.LessOrEqual(t, sess.TTL(), 30*time.Minute)
	assert.Greater(t, sess.TTL(), 29*time.Minute)
}

func TestSessionEndsAtTheCeilingDespiteRenewals(t *testing.T) {
	mgr, sess := leased(t, 300*time.Millisecond, 600*time.Millisecond)
	start := time.Now()
	for {
		if _, ok := mgr.Get(sess.ID()); !ok {
			break
		}
		require.Less(t, time.Since(start), 10*time.Second, "the session outlived its ceiling")
		sess.Renew()
		time.Sleep(20 * time.Millisecond)
	}
	assert.GreaterOrEqual(t, time.Since(start), 500*time.Millisecond, "renewals kept it until the ceiling")
}

func TestRenewFailsOnceClosedOrSuspended(t *testing.T) {
	_, sess := leased(t, time.Hour, 0)
	sess.mu.Lock()
	sess.suspended = true
	sess.mu.Unlock()
	assert.False(t, sess.Renew())

	_, closed := leased(t, time.Hour, 0)
	closed.Close("test")
	assert.False(t, closed.Renew())
}

func TestRenewLeavesAFixedSessionAlone(t *testing.T) {
	h := newHarness(t)
	assert.Zero(t, h.sess.Lease())
	before := h.sess.TTL()
	require.True(t, h.sess.Renew())
	assert.LessOrEqual(t, h.sess.TTL(), before)
}

func TestLeaseConfigurationBounds(t *testing.T) {
	mgr, err := NewManager(Config{Resolver: &staticResolver{}, Audit: &memAudit{}, Lease: 30 * 24 * time.Hour})
	require.NoError(t, err)
	assert.Equal(t, defaultMaxLifetime, mgr.cfg.MaxLifetime)
	assert.Equal(t, defaultMaxLifetime, mgr.cfg.Lease, "a lease never exceeds the ceiling")

	mgr, err = NewManager(Config{Resolver: &staticResolver{}, Audit: &memAudit{}})
	require.NoError(t, err)
	assert.Zero(t, mgr.cfg.Lease)
	assert.Zero(t, mgr.cfg.MaxLifetime)
}

func TestSessionCAIsValidThroughTheCeiling(t *testing.T) {
	_, sess := leased(t, time.Minute, 48*time.Hour)
	assert.True(t, sess.ca.cert.NotAfter.After(time.Now().Add(48*time.Hour)), "CA expires at %v", sess.ca.cert.NotAfter)

	_, sess = leased(t, time.Minute, 0)
	assert.True(t, sess.ca.cert.NotAfter.After(time.Now().Add(defaultMaxLifetime)), "default ceiling")

	h := newHarness(t)
	assert.True(t, h.sess.ca.cert.NotAfter.Before(time.Now().Add(maxTTL+time.Hour)), "a fixed session keeps its short CA")
}

func TestLeaseKeyIsRandomAndCheckedInConstantTime(t *testing.T) {
	_, a := leased(t, time.Hour, 0)
	_, b := leased(t, time.Hour, 0)
	assert.Len(t, a.LeaseKey(), 32, "128 bits, hex encoded")
	assert.NotEqual(t, a.LeaseKey(), b.LeaseKey())
	assert.NotEqual(t, a.ID(), a.LeaseKey())
	assert.True(t, LeaseKeyMatches(a.LeaseKey(), a.LeaseKey()))
	assert.False(t, LeaseKeyMatches(a.LeaseKey(), b.LeaseKey()))
	assert.False(t, LeaseKeyMatches(a.LeaseKey(), a.ID()))
	assert.False(t, LeaseKeyMatches(a.LeaseKey(), ""))
	assert.False(t, LeaseKeyMatches("", ""), "an empty key never matches")
	for _, v := range a.Placeholders() {
		assert.NotContains(t, v, a.LeaseKey())
	}
}

func TestRenewStartsTheUseBudgetAgain(t *testing.T) {
	h := newHarness(t, func(c *Config, _ *OpenRequest) { c.MaxUses = 2; c.Lease = time.Hour })
	c := h.client(false)
	hdr := func() map[string]string { return map[string]string{"Authorization": "Bearer " + h.placeholder()} }
	status := func() int {
		resp, _ := h.do(c, "GET", "https://api.stripe.com/a", nil, hdr())
		return resp.StatusCode
	}
	assert.Equal(t, http.StatusOK, status())
	assert.Equal(t, http.StatusOK, status())
	assert.Equal(t, http.StatusTooManyRequests, status(), "the budget of a renewal window is spent")

	require.True(t, h.sess.Renew())
	assert.Equal(t, http.StatusOK, status(), "a renewal starts a new window")
	assert.Equal(t, http.StatusOK, status())
	assert.Equal(t, http.StatusTooManyRequests, status())
}

func TestRenewKeepsTheManagerWideLimit(t *testing.T) {
	m, err := NewManager(Config{Resolver: &staticResolver{}, Audit: &memAudit{}, Lease: time.Hour, MaxSubstitutions: 2, MaxUses: 100})
	require.NoError(t, err)
	t.Cleanup(m.Close)
	sess, err := m.Open(OpenRequest{Template: stripeTemplate()})
	require.NoError(t, err)
	e := sess.entries
	require.NoError(t, sess.consume(e))
	require.NoError(t, sess.consume(e))
	require.True(t, sess.Renew())
	assert.ErrorIs(t, sess.consume(e), errExhausted, "renewing does not reset the manager-wide count")
}

func TestFixedSessionUseCountIsNotResetByRenew(t *testing.T) {
	h := newHarness(t, func(c *Config, _ *OpenRequest) { c.MaxUses = 1 })
	require.NoError(t, h.sess.consume(h.sess.entries))
	require.True(t, h.sess.Renew())
	assert.ErrorIs(t, h.sess.consume(h.sess.entries), errExhausted)
}

func TestAuditNeverCarriesTheSessionID(t *testing.T) {
	h := newHarness(t, func(c *Config, _ *OpenRequest) { c.Lease = time.Hour })
	c := h.client(false)
	h.do(c, "GET", "https://api.stripe.com/a", nil, map[string]string{"Authorization": "Bearer " + h.placeholder()})
	h.do(c, "GET", "https://api.stripe.com/a", nil, map[string]string{"X-Leak": h.placeholder()})
	h.sess.Close("test")

	dump := h.audit.dump()
	assert.NotContains(t, dump, h.sess.ID(), "the raw id is a handle on the session")
	assert.NotContains(t, dump, h.sess.LeaseKey())

	want := AuditID(h.mgr.auditKey, h.sess.ID())
	assert.NotEqual(t, h.sess.ID(), want)
	var seen int
	for _, action := range []audit.Action{audit.ActionProxySession, audit.ActionPlaceholderMisuse} {
		for _, ev := range h.audit.actions(action) {
			assert.Equal(t, want, ev.Extra["session_id_hmac"], string(action))
			seen++
		}
	}
	assert.GreaterOrEqual(t, seen, 3, "opened, misuse and closed events correlate")
	assert.NotContains(t, h.sess.ca.cert.Subject.CommonName, h.sess.ID()[:8], "the CA the child holds does not name the session")
}

func TestAuditIDDependsOnTheManagerKey(t *testing.T) {
	k1, err := NewAuditKey()
	require.NoError(t, err)
	k2, err := NewAuditKey()
	require.NoError(t, err)
	assert.Equal(t, AuditID(k1, "id"), AuditID(k1, "id"))
	assert.NotEqual(t, AuditID(k1, "id"), AuditID(k2, "id"))
	assert.NotEqual(t, AuditID(k1, "id"), AuditID(k1, "other"))
}
