//go:build !windows

package cli

import (
	"path/filepath"
	"testing"

	"github.com/keylatch/keylatch/internal/brokerapi"
	"github.com/keylatch/keylatch/internal/configbackup"
	"github.com/keylatch/keylatch/internal/crypto/envelope"
	"github.com/keylatch/keylatch/internal/policy/connpolicy"
	"github.com/keylatch/keylatch/internal/presence/presencetest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// cbBrokerPolicy is a broker whose policy holds one document, named after
// the connection, and a rules file.
func cbBrokerPolicy(t *testing.T, conn string) *fakeBroker {
	t.Helper()
	body, err := connpolicy.Marshal(connpolicy.Document{SchemaVersion: connpolicy.SchemaVersion, Connection: conn, Default: "deny"})
	require.NoError(t, err)
	files := map[string][]byte{
		"policy.json":                           []byte(`{"default_deny":true}`),
		"policy.d/" + connpolicy.FileName(conn): body,
	}
	f := &fakeBroker{handler: func(r brokerapi.Request) brokerapi.Response {
		if r.Op == brokerapi.OpPolicyExport {
			return brokerapi.Response{OK: true, Bundle: &brokerapi.Bundle{Files: files}}
		}
		return brokerapi.Response{}
	}}
	useFakeBroker(t, f)
	return f
}

func TestBackupWithBrokerHoldsTheBrokersPolicy(t *testing.T) {
	f := caNewVault(t, envelope.XChaCha20Poly1305)
	cbSeedConfig(t, f)
	cbBrokerPolicy(t, "brokered-conn")
	archive := cbBackup(t)
	a, err := configbackup.ReadFile(archive)
	require.NoError(t, err)
	var names []string
	for _, file := range a.Files {
		if configbackup.PolicyEntry(file.Name) {
			names = append(names, file.Name)
		}
	}
	assert.ElementsMatch(t, []string{"policy.d/" + connpolicy.FileName("brokered-conn"), "policy.json"}, names)
}

func TestRestoreWithBrokerSendsThePolicyToTheBroker(t *testing.T) {
	f := caNewVault(t, envelope.XChaCha20Poly1305)
	cbSeedConfig(t, f)
	archive := cbBackup(t)
	localPolicy := cbTree(t, filepath.Join(f.configDir, "policy.d"))
	require.NotEmpty(t, localPolicy)

	b := cbBrokerPolicy(t, "brokered-conn")
	presencetest.Approve(t)
	out, errOut, err := caRun(t, nil, "config", "restore", "--dry-run", archive)
	require.NoError(t, err, errOut)
	assert.Contains(t, out, "policy.d/"+connpolicy.FileName("brokered-conn"))
	for _, c := range b.calls {
		assert.NotEqual(t, brokerapi.OpPolicyAccept, c.Op, "a dry run must not change the broker's policy")
	}

	out, errOut, err = caRun(t, nil, "config", "restore", archive)
	require.NoError(t, err, errOut)
	assert.Contains(t, out, "the broker accepted the policy")
	accept := b.calls[len(b.calls)-1]
	require.Equal(t, brokerapi.OpPolicyAccept, accept.Op)
	assert.NotEmpty(t, accept.Proof)
	assert.NotEmpty(t, accept.Base)
	assert.Contains(t, accept.Files, "policy.json")
	assert.NotContains(t, accept.Files, "policy.d/"+connpolicy.FileName("brokered-conn"), "documents the backup lacks are replaced")
	assert.Greater(t, len(accept.Files), 1)
	assert.Equal(t, localPolicy, cbTree(t, filepath.Join(f.configDir, "policy.d")), "this user's policy directory is not the broker's policy")
}

func TestRestoreReplacesABrokerPolicyThatUsesRetiredNames(t *testing.T) {
	f := caNewVault(t, envelope.XChaCha20Poly1305)
	cbSeedConfig(t, f)
	archive := cbBackup(t)

	stale := "policy.d/" + connpolicy.FileName("stale-conn")
	b := &fakeBroker{handler: func(r brokerapi.Request) brokerapi.Response {
		if r.Op == brokerapi.OpPolicyExport {
			return brokerapi.Response{OK: true, Bundle: &brokerapi.Bundle{Files: map[string][]byte{
				"policy.json": []byte(`{"default_deny":true}`),
				stale:         []byte(`{"schema_version":2,"connection":"stale-conn","default":"deny","callers":{"agent":{"allow":true,"tiers":["D` + `3"]}}}`),
			}}}
		}
		return brokerapi.Response{}
	}}
	useFakeBroker(t, b)
	presencetest.Approve(t)

	out, errOut, err := caRun(t, nil, "config", "restore", "--dry-run", archive)
	require.NoError(t, err, errOut)
	assert.Contains(t, out, stale)

	out, errOut, err = caRun(t, nil, "config", "restore", archive)
	require.NoError(t, err, errOut)
	assert.Contains(t, out, "the broker accepted the policy")
	accept := b.calls[len(b.calls)-1]
	require.Equal(t, brokerapi.OpPolicyAccept, accept.Op)
	assert.NotContains(t, accept.Files, stale, "the unreadable document is replaced by the backup's set")
}
