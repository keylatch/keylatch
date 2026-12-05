package cli

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keylatch/keylatch/internal/audit"
	"github.com/keylatch/keylatch/internal/brokerapi"
	"github.com/keylatch/keylatch/internal/llmcontext"
)

// noLocalAuditLog makes every attempt to open this user's audit log fail the
// way it does for a user whose keys live in the system broker: there is no
// local keyring.
func noLocalAuditLog(t *testing.T) {
	t.Helper()
	prev := openAuditLoggerFn
	openAuditLoggerFn = func() (*audit.Logger, func(), error) {
		return nil, func() {}, errors.New("audit: load keys: open keyring: no such file or directory")
	}
	t.Cleanup(func() { openAuditLoggerFn = prev })
}

// With the system broker the broker records the change and refuses it when its
// own log cannot, so a user with no local keyring can still make changes.
func TestBrokerModeChangesNeedNoLocalAuditLog(t *testing.T) {
	brokerStoreFixture(t)
	noLocalAuditLog(t)
	ctx := context.Background()

	require.NoError(t, requireAuditReady("connection add"))
	assert.NoError(t, recordConnect(ctx, "demo", "broker", nil))
	assert.NoError(t, recordPolicyChange(ctx, audit.OutcomeOK, "allow", "demo", "", ""))
	assert.NoError(t, recordConfigBackup(ctx, 3))
	assert.NoError(t, recordEventStrict(ctx, audit.Event{Action: audit.ActionConfigRestore, Outcome: audit.OutcomeOK}))
}

// Without the broker this user's own log is the record, so a change it cannot
// record is refused before it is made, and one it fails to record afterwards
// is reported.
func TestInUserChangesStillNeedTheLocalAuditLog(t *testing.T) {
	prev := brokerInstalled
	brokerInstalled = func(llmcontext.Lookup) bool { return false }
	t.Cleanup(func() { brokerInstalled = prev })
	noLocalAuditLog(t)
	ctx := context.Background()

	err := requireAuditReady("connection add")
	var cliErr *CLIError
	require.ErrorAs(t, err, &cliErr)
	assert.Equal(t, "SecurityBlock", cliErr.Class)
	assert.Error(t, recordConnect(ctx, "demo", "file", nil))
	assert.Error(t, recordPolicyChange(ctx, audit.OutcomeOK, "allow", "demo", "", ""))
}

// connection add with the broker: the credential goes to the broker and the
// command succeeds although this user has no local keyring.
func TestBrokerModeConnectionAddWithoutALocalKeyring(t *testing.T) {
	_, b := brokerStoreFixture(t)
	noLocalAuditLog(t)
	ccProvider(t, "ccbroker")

	_, errOut, err := ccRun(t, ccSecret("broker"), "connection", "add", "ccbroker", "-f", "api_key=@-", "--no-test")
	require.NoError(t, err, errOut)
	var set bool
	for _, r := range b.requests {
		if r.Op == brokerapi.OpSecretSet {
			set = true
		}
	}
	assert.True(t, set, "the credential was written through the broker")
}
