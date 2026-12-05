package cli

import (
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keylatch/keylatch/internal/audit"
	"github.com/keylatch/keylatch/internal/exitcode"
)

// closedAuditLog makes every command open an audit log that can no longer
// write, as a logger does once a write or fsync has failed.
func closedAuditLog(t *testing.T, open func() *audit.Logger) {
	t.Helper()
	prev := openAuditLoggerFn
	openAuditLoggerFn = func() (*audit.Logger, func(), error) {
		l := open()
		require.NoError(t, l.Close())
		return l, func() {}, nil
	}
	t.Cleanup(func() { openAuditLoggerFn = prev })
}

func TestCallIsRefusedBeforeTheCredentialIsReadWhenTheAuditLogCannotRecord(t *testing.T) {
	up := ccProvider(t, "ccaudit")
	secret := ccSecret("auditdown")
	ccConnectNoTest(t, "ccaudit", secret)
	_, open := capturedAudit(t)
	closedAuditLog(t, open)

	out, errOut, err := ccRun(t, "", "run", "ccaudit", "--action", "list-models", "--no-daemon-start", "--runtime", "gateway")
	var cliErr *CLIError
	require.True(t, errors.As(err, &cliErr), "error = %v", err)
	assert.Equal(t, exitcode.SecurityBlock, cliErr.Code)
	assert.Contains(t, cliErr.Message, "audit log cannot record this call")
	auths, _ := up.seen()
	assert.Empty(t, auths, "the provider was called without an audit trail")
	ccAssertNoLeak(t, secret, out, errOut)
}

func TestCallRecordFailureIsReportedNotDropped(t *testing.T) {
	_, open := capturedAudit(t)
	l := open()
	require.NoError(t, l.Close())
	err := recordCall(t.Context(), l, "ccaudit", "list-models", "human", nil, nil)
	require.Error(t, err)
	require.Error(t, recordSet(t.Context(), l, "ccaudit.api_key", "file", nil))
}
