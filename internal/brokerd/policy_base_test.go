package brokerd

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keylatch/keylatch/internal/brokerapi"
)

func TestAcceptIsRefusedWhenThePolicyChangedSinceItWasRead(t *testing.T) {
	w := newSessWorld(t, nil)
	rules := defaultRules(t)
	read := map[string][]byte{"policy.json": rules, "policy.d/npm.json": []byte(`{"schema_version":2,"connection":"npm","default":"deny","callers":{"host":{"allow":true,"runtimes":["placeholder"]}}}`)}
	require.NoError(t, w.p.policy.Accept(read, "first"))
	base := brokerapi.PolicyBase(read)

	exported, err := w.p.policy.Export()
	require.NoError(t, err)
	assert.Equal(t, base, brokerapi.PolicyBase(exported.Files), "an export names the base a client sends back")

	// A deny is accepted between the read and the write.
	denied := map[string][]byte{"policy.json": rules, "policy.d/npm.json": []byte(`{"schema_version":2,"connection":"npm","default":"deny","callers":{"host":"deny"}}`)}
	require.NoError(t, w.p.policy.AcceptBase(denied, "deny", base))

	stale := map[string][]byte{"policy.json": rules, "policy.d/npm.json": []byte(`{"schema_version":2,"connection":"npm","default":"deny","callers":{"host":{"allow":true,"runtimes":["placeholder","adapter"]}}}`)}
	err = w.p.policy.AcceptBase(stale, "allow", base)
	require.ErrorIs(t, err, ErrPolicyChanged)
	assert.Contains(t, err.Error(), "run the command again")
	current, err := w.p.policy.onDisk()
	require.NoError(t, err)
	assert.Equal(t, denied["policy.d/npm.json"], current["policy.d/npm.json"], "the revoked allow did not come back")
	assert.Equal(t, PolicySigned, w.p.policy.Verify().State)

	// Read again, the same change goes through; an empty base accepts as before.
	require.NoError(t, w.p.policy.AcceptBase(stale, "allow", brokerapi.PolicyBase(denied)))
	require.NoError(t, w.p.policy.Accept(denied, "anything"))
	_ = context.Background()
}

func TestAcceptLeavesThePolicyInForceWhenItCannotBeWritten(t *testing.T) {
	w := newSessWorld(t, nil)
	good := map[string][]byte{"policy.json": defaultRules(t)}
	require.NoError(t, w.p.policy.Accept(good, "first"))
	// A policy file the enforcer cannot load is refused before anything on disk
	// changes.
	require.Error(t, w.p.policy.Accept(map[string][]byte{"policy.json": []byte("not json")}, "bad"))
	assert.Equal(t, PolicySigned, w.p.policy.Verify().State)
}
