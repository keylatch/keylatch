//go:build !windows

package control

import (
	"context"
	"net/http"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keylatch/keylatch/internal/audit"
	"github.com/keylatch/keylatch/internal/providermint"
)

// leaseSpan is the lease the daemons below grant: the shortest the wire format
// can carry, since a lease is reported in whole seconds.
const leaseSpan = time.Second

func withLease(s *mintedSpec) { s.lease = leaseSpan }

// A run whose child outlives several leases keeps its session, and with it the
// minted credential, because the client renews the lease while the child runs.
func TestMintedLeaseKeepsARunAliveBeyondItsInitialLease(t *testing.T) {
	f, st := startGCPDaemon(t, withLease)
	const stay = 3*leaseSpan + 200*time.Millisecond

	begin := time.Now()
	rep, _, _ := runMintedChild(t, f, "gcp", "gcp", map[string]string{
		"HELPER_URLS":     gcpBoundURL,
		"HELPER_SLEEP_MS": "3200",
	})
	require.GreaterOrEqual(t, time.Since(begin), stay, "the child stayed past three leases")

	require.Len(t, rep.Calls, 1)
	assert.Equal(t, http.StatusOK, rep.Calls[0].Status, "the request after three leases was served: %s", rep.Calls[0].Err)
	assert.Equal(t, []string{"Bearer " + st.token(1)}, f.api.authSeen())
	assert.Zero(t, f.count(audit.ActionProxySession, map[string]any{"reason": "expired"}), "the session never lapsed")
	assert.Equal(t, 1, f.count(audit.ActionProxySession, map[string]any{"reason": "run_ended"}))
	assert.Equal(t, 1, f.count(audit.ActionMint, map[string]any{"reason": "released"}))
}

// A client that stops renewing loses the session one lease after its last
// renewal, and the credential behind it is released.
func TestMintedLeaseEndsOneLeaseAfterRenewalsStop(t *testing.T) {
	f, st := startGCPDaemon(t, withLease)
	run := f.startRun(t, "gcp")
	require.EqualValues(t, leaseSpan.Seconds(), run.sess.LeaseSeconds)
	id := run.sess.ProxyID

	lost := make(chan struct{}, 1)
	stopRenewing := run.c.KeepLeased(id, run.sess.LeaseKey, time.Duration(run.sess.LeaseSeconds)*time.Second, func() { lost <- struct{}{} })
	defer stopRenewing()

	time.Sleep(3*leaseSpan + 200*time.Millisecond)
	got, err := run.get(gcpBoundURL)
	require.NoError(t, err, "a renewed session serves requests after three leases")
	require.Equal(t, http.StatusOK, got.status, got.body)

	stopRenewing()
	stopped := time.Now()
	require.Eventually(t, func() bool { _, ok := f.mgr.Get(id); return !ok }, 5*leaseSpan, 25*time.Millisecond, "the session outlived its lease")
	lapsed := time.Since(stopped)
	assert.GreaterOrEqual(t, lapsed, leaseSpan/4, "the lease runs from the last renewal, which was at most a third of a lease before the stop")
	assert.LessOrEqual(t, lapsed, 2*leaseSpan)
	assert.Empty(t, lost, "the client stopped renewing on its own; the daemon had not refused a renewal")

	assert.Equal(t, 1, f.count(audit.ActionProxySession, map[string]any{"reason": "expired"}))
	assert.Equal(t, 1, f.count(audit.ActionMint, map[string]any{"reason": "released"}))
	creds := f.credentials()
	require.Len(t, creds, 1)
	_, err = creds[0].Value(context.Background(), providermint.AccessTokenField)
	assert.Error(t, err, "the credential is closed with the session")
	assert.Equal(t, 1, st.issued())

	assert.ErrorIs(t, run.c.RenewSession(id, run.sess.LeaseKey), ErrSessionEnded, "a lapsed session is not revived")
	fresh, stop := f.proxiedClient(t, f.connect(t), run.sess)
	defer stop()
	_, err = doRequest(fresh, http.MethodGet, gcpBoundURL, "", "")
	assert.Error(t, err)
	assert.Len(t, f.api.seen(), 1, "nothing reached the upstream after the lease ended")
}

// The session id reaches the child through credential-helper environments; the
// lease key never does, so a child that outlives its client cannot keep the
// session alive.
func TestMintedSessionIDAloneCannotRenew(t *testing.T) {
	f, _ := startGCPDaemon(t, withLease)
	run := f.startRun(t, "gcp")
	id, key := run.sess.ProxyID, run.sess.LeaseKey
	require.Len(t, key, 32)
	for _, e := range run.sess.Env.Set {
		assert.NotContains(t, e.Value, key, "the child environment must not carry the lease key: %s", e.Name)
	}

	assert.ErrorIs(t, run.c.RenewSession(id, ""), ErrSessionEnded)
	assert.ErrorIs(t, run.c.RenewSession(id, id), ErrSessionEnded)
	assert.NoError(t, run.c.RenewSession(id, key))
}
