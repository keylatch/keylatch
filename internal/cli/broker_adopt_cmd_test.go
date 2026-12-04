//go:build !windows

package cli

import (
	"context"
	"encoding/json"
	"os"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keylatch/keylatch/internal/backend"
	"github.com/keylatch/keylatch/internal/brokerapi"
	"github.com/keylatch/keylatch/internal/brokerd"
	"github.com/keylatch/keylatch/internal/crypto/envelope"
	"github.com/keylatch/keylatch/internal/exitcode"
	"github.com/keylatch/keylatch/internal/llmcontext"
	"github.com/keylatch/keylatch/internal/paths"
)

const adoptedPath = "default/ai/openai/apikey"

// adoptFixture is an in-user install with one stored secret and a policy
// file, and a broker that confirms what it was sent with the keyed hash. The
// secret is stored before the broker is installed; adopt reads it from the
// user's own store, not through the broker.
func adoptFixture(t *testing.T) (*caFixture, *fakeBroker) {
	t.Helper()
	f := caNewVault(t, envelope.XChaCha20Poly1305)
	require.NoError(t, newDispatchedStore(f.cfg, f.env).Set(context.Background(), adoptedPath, []byte(caSecret("adopted")), backend.Meta{}))
	require.NoError(t, os.WriteFile(paths.Policy(llmcontext.DefaultLookup), []byte(`{"default_deny":true}`), 0o600))
	b := &fakeBroker{handler: func(r brokerapi.Request) brokerapi.Response {
		switch r.Op {
		case brokerapi.OpMigrateImport:
			macs := map[string]string{}
			for _, it := range r.Items {
				macs[it.Path] = brokerd.KeyedHash(r.Nonce, it.Path, it.Value)
			}
			return brokerapi.Response{OK: true, MACs: macs}
		}
		return brokerapi.Response{}
	}}
	useFakeBroker(t, b)
	return f, b
}

func TestBrokerAdoptMovesTheInUserInstall(t *testing.T) {
	f, b := adoptFixture(t)
	out, errOut, err := caRun(t, nil, "broker", "adopt")
	require.NoError(t, err, errOut)
	assert.Contains(t, out, "adopted 1 secret(s), 1 verified; 1 policy file(s); 0 gateway token(s) revoked")
	var moved []string
	for _, c := range b.calls {
		if c.Op == brokerapi.OpMigrateImport {
			for _, it := range c.Items {
				moved = append(moved, it.Path)
			}
		}
	}
	assert.Equal(t, []string{adoptedPath}, moved, "the in-user secret is listed and sent to the broker")
	assert.Contains(t, out, "shredded identity")
	assert.Contains(t, b.ops(), brokerapi.OpMigrateImport)
	assert.Contains(t, b.ops(), brokerapi.OpPolicyAccept)

	_, statErr := os.Stat(f.identity)
	assert.True(t, os.IsNotExist(statErr), "the in-user identity is shredded")
	_, statErr = os.Stat(paths.BrokerAdopted(llmcontext.DefaultLookup))
	assert.NoError(t, statErr, "the adoption marker is written")
}

func TestBrokerAdoptJSON(t *testing.T) {
	adoptFixture(t)
	out, errOut, err := caRun(t, nil, "--json", "broker", "adopt")
	require.NoError(t, err, errOut)
	var res brokerd.AdoptResult
	require.NoError(t, json.Unmarshal([]byte(out), &res), out)
	assert.Equal(t, 1, res.PolicyFiles)
	assert.Equal(t, 1, res.Secrets)
	assert.Contains(t, res.Shredded, "identity")
}

func TestBrokerAdoptLeavesTheInstallWhenTheBrokerConfirmsTheWrongValue(t *testing.T) {
	f, b := adoptFixture(t)
	b.handler = func(r brokerapi.Request) brokerapi.Response {
		if r.Op == brokerapi.OpMigrateImport {
			return brokerapi.Response{OK: true, MACs: map[string]string{adoptedPath: "wrong"}}
		}
		return brokerapi.Response{}
	}
	_, _, err := caRun(t, nil, "broker", "adopt")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "your in-user install was left untouched")
	assert.Equal(t, exitcode.OperationFailed, caExitCode(err))
	_, statErr := os.Stat(f.identity)
	assert.NoError(t, statErr, "nothing is shredded when verification fails")
}

func TestBrokerAdoptReportsARefusedMigration(t *testing.T) {
	_, b := adoptFixture(t)
	b.handler = func(r brokerapi.Request) brokerapi.Response {
		if r.Op == brokerapi.OpMigrateImport {
			return brokerapi.Response{Code: brokerapi.CodeRefused, Error: "store not empty"}
		}
		return brokerapi.Response{}
	}
	_, _, err := caRun(t, nil, "broker", "adopt")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "broker adopt: the broker refused the migration: store not empty")
	assert.NotContains(t, err.Error(), "left untouched")
}

func TestBrokerUninstallExportRestoresSecretsAndNeedsRootToRemoveTheService(t *testing.T) {
	caNewVault(t, envelope.XChaCha20Poly1305)
	b := &fakeBroker{handler: func(r brokerapi.Request) brokerapi.Response {
		if r.Op == brokerapi.OpMigrateExport {
			return brokerapi.Response{OK: true, Items: []brokerapi.Item{{Path: adoptedPath, Value: []byte(caSecret("restored"))}}}
		}
		return brokerapi.Response{}
	}}
	useFakeBroker(t, b)
	prev := processElevated
	processElevated = func() bool { return false }
	t.Cleanup(func() { processElevated = prev })

	out, errOut, err := caRun(t, nil, "broker", "uninstall", "--export")
	require.NoError(t, err, errOut)
	assert.Contains(t, out, "restored 1 secret(s) into your in-user install")
	assert.Contains(t, out, "the broker is still installed")
	who, _ := privilegeWords()
	assert.Contains(t, out, "to remove its service, run these as "+who+":")
	steps, err := brokerRemoveCommands()
	require.NoError(t, err)
	goCode := false
	for _, step := range steps {
		goCode = goCode || step.do != nil
	}
	if goCode {
		// Steps that are Go code cannot be pasted, so the one command that does
		// them all is offered, and none of the steps as a script or a list.
		assert.Contains(t, out, "  sudo keylatch broker uninstall\n")
		for _, step := range steps {
			if step.do == nil {
				assert.NotContains(t, out, step.describe(), "a list of programs is not offered beside the command")
			}
		}
		return
	}
	for _, step := range steps {
		assert.Contains(t, out, step.describe(), "the removal steps for this OS are printed")
	}
}

func TestBrokerExportToUserReportsARefusal(t *testing.T) {
	caNewVault(t, envelope.XChaCha20Poly1305)
	useFakeBroker(t, &fakeBroker{handler: func(r brokerapi.Request) brokerapi.Response {
		if r.Op == brokerapi.OpMigrateExport {
			return brokerapi.Response{Code: brokerapi.CodeRefused, Error: "nothing to export"}
		}
		return brokerapi.Response{}
	}})
	_, _, err := caRun(t, nil, "broker", "uninstall", "--export")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "broker uninstall --export: the broker refused the export")
}

func TestBrokerRotateKeysReportsARefusal(t *testing.T) {
	useFakeBroker(t, &fakeBroker{handler: func(r brokerapi.Request) brokerapi.Response {
		if r.Op == brokerapi.OpRotateKeys {
			return brokerapi.Response{Code: brokerapi.CodeRefused, Error: "not approved"}
		}
		return brokerapi.Response{}
	}})
	_, err := run(t, newBrokerRotateKeysCmd())
	require.Error(t, err)
	assert.Contains(t, err.Error(), "broker rotate-keys: not approved")
}

func TestBrokerFailureNamesTheCodes(t *testing.T) {
	for code, want := range map[string]int{
		brokerapi.CodePresenceRequired: exitcode.SecurityBlock,
		brokerapi.CodeNotFound:         exitcode.Missing,
		brokerapi.CodeBadRequest:       exitcode.UserError,
		"":                             exitcode.OperationFailed,
	} {
		err := brokerFailure("op", brokerapi.Response{Code: code, Error: "why"})
		assert.Equal(t, want, caExitCode(err), "code %q", code)
		assert.Contains(t, err.Error(), "op: why")
	}
}
