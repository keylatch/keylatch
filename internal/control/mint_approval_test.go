//go:build !windows

package control

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/keylatch/keylatch/internal/policy/connpolicy"
	"github.com/keylatch/keylatch/internal/policy/enforce"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// approvals records the approval requests a daemon collects and answers them.
type approvals struct {
	mu     sync.Mutex
	seen   []ApprovalRequest
	refuse bool
}

func (a *approvals) approve(_ context.Context, req ApprovalRequest) (string, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.seen = append(a.seen, req)
	if a.refuse {
		return "", errors.New("declined")
	}
	return "approval-1", nil
}

func (a *approvals) requests() []ApprovalRequest {
	a.mu.Lock()
	defer a.mu.Unlock()
	return append([]ApprovalRequest(nil), a.seen...)
}

// askWithTTL is a policy that allows the run once a person approves it, for at
// most ttl.
func askWithTTL(ttl time.Duration) func(context.Context, enforce.Request) enforce.Decision {
	return func(context.Context, enforce.Request) enforce.Decision {
		return enforce.Decision{Allow: true, Approval: connpolicy.ApprovalAsk, MaxTTL: ttl}
	}
}

// TestApprovalNamesTheHostsTheMintedTokenIsSentTo proves the approval prompt
// for an OAuth run names the policy's api_hosts, which the template does not
// list, and that the approved session ends on the policy's TTL instead of
// living on its renewed lease.
func TestApprovalNamesTheHostsTheMintedTokenIsSentTo(t *testing.T) {
	ap := &approvals{}
	f, st := startOAuthDaemon(t, func(s *mintedSpec) {
		s.lease = time.Hour
		s.decide = askWithTTL(2 * time.Minute)
		s.approve = ap.approve
	})
	run := f.startRun(t, "oauth-refresh")

	reqs := ap.requests()
	require.Len(t, reqs, 1)
	assert.Equal(t, []string{"api.example.com"}, reqs[0].Hosts, "the prompt names the hosts the token is swapped toward")
	assert.Equal(t, 2*time.Minute, reqs[0].TTL)
	assert.Zero(t, st.issued(), "asking for approval mints nothing")

	sess, ok := f.mgr.Get(run.sess.ProxyID)
	require.True(t, ok)
	assert.LessOrEqual(t, sess.TTL(), 2*time.Minute, "the session lives no longer than the policy allows")
	assert.True(t, sess.Renew())
	assert.LessOrEqual(t, sess.TTL(), 2*time.Minute, "a renewal never carries the session past the policy's TTL")
}

// TestRefusedApprovalOpensNoSession proves a declined prompt leaves no session
// and closes the credential it had opened, minting nothing.
func TestRefusedApprovalOpensNoSession(t *testing.T) {
	ap := &approvals{refuse: true}
	f, st := startOAuthDaemon(t, func(s *mintedSpec) {
		s.decide = askWithTTL(0)
		s.approve = ap.approve
	})
	resp, err := f.connect(t).RunSession(RunRequest{Connection: "oauth-refresh", Command: []string{"true"}})
	require.NoError(t, err)
	assert.False(t, resp.OK)
	assert.Contains(t, resp.Error, "approval refused")
	require.Len(t, ap.requests(), 1)
	assert.Equal(t, []string{"api.example.com"}, ap.requests()[0].Hosts)

	assert.Zero(t, st.issued())
	require.NotEmpty(t, f.credentials(), "the credential is opened before the prompt, to bind its hosts")
	for _, cred := range f.credentials() {
		_, err := cred.Value(context.Background(), "access_token")
		assert.ErrorContains(t, err, "closed", "the credential opened for the prompt is closed")
	}
}
