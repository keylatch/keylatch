//go:build !windows

package cli

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keylatch/keylatch/internal/brokerapi"
	"github.com/keylatch/keylatch/internal/callerkind"
	"github.com/keylatch/keylatch/internal/policy/connpolicy"
	"github.com/keylatch/keylatch/internal/registry"
)

func loadDoc(t *testing.T, dir, connection string) connpolicy.Document {
	t.Helper()
	docs, err := connpolicy.Store{Dir: dir + "/policy.d"}.LoadAll()
	require.NoError(t, err)
	doc, ok := docs[connection]
	require.True(t, ok, "no document for %s", connection)
	return doc
}

func TestPolicyAllowKindWritesTheConnectionDocument(t *testing.T) {
	dir := policyTestDir(t)
	_, err := runCLI(t, "policy", "init")
	require.NoError(t, err)

	out, err := runCLI(t, "policy", "allow", "npm", "--as", "host", "--runtime", "placeholder", "--ttl", "10m")
	require.NoError(t, err, out)
	assert.Contains(t, out, "host callers may use npm under placeholder")

	doc := loadDoc(t, dir, "npm")
	assert.Equal(t, "deny", doc.Default)
	rule := doc.Callers[callerkind.Host]
	assert.True(t, rule.Allow)
	assert.Equal(t, []string{"placeholder"}, rule.Runtimes)
	assert.Equal(t, "10m", rule.TTL)

	// The document decides: a host caller is allowed under placeholder and nothing else
	// changed for the other kinds.
	out, err = runCLI(t, "policy", "check", "npm", "--as", "host", "--runtime", "placeholder", "--json")
	require.NoError(t, err, out)
	assert.Contains(t, out, `"allow": true`)
	_, err = runCLI(t, "policy", "check", "npm", "--as", "agent", "--json")
	assert.Error(t, err, "agents stay denied")

	// A second allow for another kind edits the same document, and deny turns
	// the host rule off again.
	_, err = runCLI(t, "policy", "allow", "npm", "--as", "agent", "--runtime", "gateway")
	require.NoError(t, err)
	_, err = runCLI(t, "policy", "deny", "npm", "--as", "host")
	require.NoError(t, err)
	doc = loadDoc(t, dir, "npm")
	assert.True(t, doc.Callers[callerkind.Agent].Allow)
	assert.False(t, doc.Callers[callerkind.Host].Allow)
}

func TestPolicyAllowKindRefusals(t *testing.T) {
	policyTestDir(t)
	for name, args := range map[string][]string{
		"unknown kind":       {"policy", "allow", "npm", "--as", "robot"},
		"unknown runtime":    {"policy", "allow", "npm", "--as", "host", "--runtime", "nope"},
		"rules-form flag":    {"policy", "allow", "npm", "--as", "host", "--capability", "inject"},
		"bad ttl":            {"policy", "allow", "npm", "--as", "host", "--ttl", "soon"},
		"two args with as":   {"policy", "allow", "npm", "stripe", "--as", "host"},
		"raw for a host":     {"policy", "allow", "npm", "--as", "host", "--runtime", "raw"},
		"unnamed runtime":    {"policy", "allow", "npm", "--as", "host", "--runtime", "no-such-runtime"},
		"one arg without as": {"policy", "allow", "npm"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := runCLI(t, args...)
			assert.Error(t, err)
		})
	}
}

func TestPolicyAllowRulesFormStillWorks(t *testing.T) {
	policyTestDir(t)
	_, err := runCLI(t, "policy", "allow", "claude-code", "openrouter")
	require.NoError(t, err)
	out, err := runCLI(t, "policy", "list", "--json")
	require.NoError(t, err)
	assert.Contains(t, out, `"openrouter"`)
}

func TestAdoptNamesTheHostAllowCommand(t *testing.T) {
	require.NoError(t, registry.InitFromConfig(context.Background(), func(string) string { return "" }))
	doc := func(connection string, host connpolicy.CallerRule) []byte {
		b, err := connpolicy.Marshal(connpolicy.Document{
			SchemaVersion: connpolicy.SchemaVersion, Connection: connection, Default: "deny",
			Callers: map[callerkind.Kind]connpolicy.CallerRule{callerkind.Host: host},
		})
		require.NoError(t, err)
		return b
	}
	bound, err := json.Marshal(registry.CustomBinding{Hosts: []string{"api.acme.example"}, Slots: []registry.Slot{{In: registry.SlotHeader, Name: "Authorization", Hosts: []string{"api.acme.example"}}}})
	require.NoError(t, err)
	unbound, err := json.Marshal(registry.CustomBinding{Hosts: []string{"api.plain.example"}})
	require.NoError(t, err)
	r := &adoptRecorder{
		paths: []string{
			"default/packages/npm/token",
			"default/payments/stripe/secret_key",
			"default/custom/acme/value",
			"default/custom/acme/binding",
			"default/custom/plain/value",
			"default/custom/plain/binding",
			"default/ai/openrouter/api_key",
			"default/ai/not-a-template/api_key",
		},
		bindings: map[string][]byte{"acme": bound, "plain": unbound},
		policy:   map[string][]byte{"policy.d/stripe.json": doc("stripe", connpolicy.CallerRule{Allow: true}), "policy.json": []byte(`{}`)},
	}
	assert.Equal(t, []string{
		"keylatch policy allow acme --as host --runtime placeholder",
		"keylatch policy allow npm --as host --runtime placeholder",
		"keylatch policy allow openrouter --as host --runtime gateway",
		"keylatch policy allow plain --as host --runtime gateway",
	}, r.hostAllowCommands(), "stripe has a host rule; a custom connection without slots and openrouter bind no placeholder, so they are served by the gateway")

	r.policy["policy.d/_default.json"] = doc(connpolicy.Fallback, connpolicy.CallerRule{Allow: true})
	assert.Empty(t, r.hostAllowCommands(), "a fallback that already allows host callers needs no command")
	r.policy["policy.d/_default.json"] = doc(connpolicy.Fallback, connpolicy.CallerRule{})
	assert.NotEmpty(t, r.hostAllowCommands(), "a fallback that denies them does")
}

func TestPolicyAllowMergesWithTheExistingEntry(t *testing.T) {
	dir := policyTestDir(t)
	store := connpolicy.Store{Dir: dir + "/policy.d"}
	require.NoError(t, store.Replace(map[string]connpolicy.Document{"npm": {
		SchemaVersion: connpolicy.SchemaVersion, Connection: "npm", Default: "deny",
		Callers: map[callerkind.Kind]connpolicy.CallerRule{callerkind.Host: {
			Allow: true, Runtimes: []string{"gateway"}, Exe: []string{"/usr/bin/npm"}, MaxRequests: 40, Approval: "ask", TTL: "5m",
		}},
	}}))

	out, err := runCLI(t, "policy", "allow", "npm", "--as", "host", "--runtime", "placeholder")
	require.NoError(t, err, out)
	rule := loadDoc(t, dir, "npm").Callers[callerkind.Host]
	assert.Equal(t, []string{"gateway", "placeholder"}, rule.Runtimes, "runtimes are added to, never replaced")
	assert.Equal(t, []string{"/usr/bin/npm"}, rule.Exe)
	assert.Equal(t, 40, rule.MaxRequests)
	assert.Equal(t, "ask", rule.Approval)
	assert.Equal(t, "5m", rule.TTL)
	assert.Contains(t, out, "kept from the existing host entry")
	assert.Contains(t, out, "max_requests 40")
	assert.Contains(t, out, "approval ask")

	// A flag that is set replaces only its own field.
	_, err = runCLI(t, "policy", "allow", "npm", "--as", "host", "--ttl", "20m")
	require.NoError(t, err)
	rule = loadDoc(t, dir, "npm").Callers[callerkind.Host]
	assert.Equal(t, "20m", rule.TTL)
	assert.Equal(t, []string{"gateway", "placeholder"}, rule.Runtimes)
	assert.Equal(t, 40, rule.MaxRequests)

	// An entry that named no runtimes uses the kind's defaults, so adding one runtime
	// must not narrow them.
	require.NoError(t, store.Replace(map[string]connpolicy.Document{"stripe": {
		SchemaVersion: connpolicy.SchemaVersion, Connection: "stripe", Default: "deny",
		Callers: map[callerkind.Kind]connpolicy.CallerRule{callerkind.Host: {Allow: true}},
	}}))
	_, err = runCLI(t, "policy", "allow", "stripe", "--as", "host", "--runtime", "placeholder")
	require.NoError(t, err)
	assert.Equal(t, []string{"gateway", "placeholder", "adapter", "minted"}, loadDoc(t, dir, "stripe").Callers[callerkind.Host].Runtimes)
}

func TestPolicyAllowEditsTheFallbackDocument(t *testing.T) {
	dir := policyTestDir(t)
	_, err := runCLI(t, "policy", "init")
	require.NoError(t, err)
	_, err = runCLI(t, "policy", "allow", connpolicy.Fallback, "--as", "host", "--runtime", "gateway")
	require.NoError(t, err)
	doc := loadDoc(t, dir, connpolicy.Fallback)
	assert.True(t, doc.Callers[callerkind.Host].Allow)
	assert.True(t, doc.Callers[callerkind.Human].Allow, "the human entry of the fallback is kept")
	out, err := runCLI(t, "policy", "check", "anything", "--as", "host", "--runtime", "gateway", "--json")
	require.NoError(t, err, out)
}

func TestPolicyAllowUsageErrors(t *testing.T) {
	policyTestDir(t)
	_, err := runCLI(t, "policy", "allow", "host", "prod")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "--as")
	assert.Contains(t, err.Error(), "prod --as host")
	_, err = runCLI(t, "policy", "allow", "npm")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "--as")
}

func TestPolicyAllowKindThroughTheBroker(t *testing.T) {
	existing, err := connpolicy.Marshal(connpolicy.Document{
		SchemaVersion: connpolicy.SchemaVersion, Connection: "npm", Default: "deny",
		Callers: map[callerkind.Kind]connpolicy.CallerRule{callerkind.Human: {Allow: true}},
	})
	require.NoError(t, err)
	f := &fakeBroker{handler: func(r brokerapi.Request) brokerapi.Response {
		if r.Op == brokerapi.OpPolicyExport {
			return brokerapi.Response{OK: true, Bundle: &brokerapi.Bundle{Files: map[string][]byte{
				"policy.json": []byte(`{"default_deny":true}`), "policy.d/npm.json": existing,
			}}}
		}
		return brokerapi.Response{}
	}}
	useFakeBroker(t, f)
	policyTestDir(t)

	out, err := runCLI(t, "policy", "allow", "npm", "--as", "host", "--runtime", "placeholder")
	require.NoError(t, err, out)
	require.Equal(t, []brokerapi.Op{brokerapi.OpPolicyExport, brokerapi.OpPresenceBegin, brokerapi.OpPolicyAccept}, f.ops(),
		"the change is proven with presence and accepted by the broker; nothing is written locally")
	accept := f.calls[2]
	assert.NotEmpty(t, accept.Proof)
	assert.Equal(t, brokerapi.PolicyBase(map[string][]byte{
		"policy.json": []byte(`{"default_deny":true}`), "policy.d/npm.json": existing,
	}), accept.Base, "the accept names the policy it was made from")
	assert.JSONEq(t, `{"default_deny":true}`, string(accept.Files["policy.json"]))
	doc, err := connpolicy.Parse(accept.Files["policy.d/npm.json"])
	require.NoError(t, err)
	assert.True(t, doc.Callers[callerkind.Human].Allow, "the existing rule is kept")
	assert.Equal(t, []string{"placeholder"}, doc.Callers[callerkind.Host].Runtimes)
}

func brokerPolicyFake(t *testing.T, files map[string][]byte) *fakeBroker {
	t.Helper()
	f := &fakeBroker{handler: func(r brokerapi.Request) brokerapi.Response {
		if r.Op == brokerapi.OpPolicyExport {
			return brokerapi.Response{OK: true, Bundle: &brokerapi.Bundle{Files: files}}
		}
		return brokerapi.Response{}
	}}
	useFakeBroker(t, f)
	return f
}

func TestPolicyAllowIsRefusedWhenThePolicyChangedSinceItWasRead(t *testing.T) {
	read := map[string][]byte{"policy.json": []byte(`{"default_deny":true}`)}
	f := brokerPolicyFake(t, read)
	prev := f.handler
	f.handler = func(r brokerapi.Request) brokerapi.Response {
		switch r.Op {
		case brokerapi.OpPolicyExport:
			resp := prev(r)
			// Another change is accepted after the export was read.
			read = map[string][]byte{"policy.json": []byte(`{"default_deny":true,"note":"changed"}`)}
			return resp
		case brokerapi.OpPolicyAccept:
			if r.Base != brokerapi.PolicyBase(read) {
				return brokerapi.Response{Code: brokerapi.CodeBadRequest, Error: "the policy changed since it was read; run the command again"}
			}
		}
		return brokerapi.Response{}
	}
	policyTestDir(t)

	out, err := runCLI(t, "policy", "allow", "npm", "--as", "host", "--runtime", "placeholder")
	require.Error(t, err, out)
	assert.Contains(t, err.Error(), "policy allow: ")
	assert.Contains(t, err.Error(), "changed since it was read")
}

func TestPolicyDenyThroughTheBroker(t *testing.T) {
	existing, err := connpolicy.Marshal(connpolicy.Document{
		SchemaVersion: connpolicy.SchemaVersion, Connection: "npm", Default: "deny",
		Callers: map[callerkind.Kind]connpolicy.CallerRule{callerkind.Host: {Allow: true, Runtimes: []string{"placeholder"}}},
	})
	require.NoError(t, err)
	f := brokerPolicyFake(t, map[string][]byte{"policy.json": []byte(`{"default_deny":true}`), "policy.d/npm.json": existing})
	policyTestDir(t)

	out, err := runCLI(t, "policy", "deny", "npm", "--as", "host")
	require.NoError(t, err, out)
	require.Equal(t, []brokerapi.Op{brokerapi.OpPolicyExport, brokerapi.OpPresenceBegin, brokerapi.OpPolicyAccept}, f.ops())
	doc, err := connpolicy.Parse(f.calls[2].Files["policy.d/npm.json"])
	require.NoError(t, err)
	assert.False(t, doc.Callers[callerkind.Host].Allow)
	assert.NotEmpty(t, f.calls[2].Base)
}
