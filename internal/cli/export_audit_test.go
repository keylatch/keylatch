package cli

import (
	"os"

	"github.com/keylatch/keylatch/internal/audit"
)

// UseTestAuditLog gives the commands in the test binary an audit log to fall
// back on, so the ones that refuse without an audit trail can run where no
// keyring is set up. The real log is tried first, and a test that points
// KEYLATCH_AUDIT_PATH somewhere unusable still sees the failure. Tests about a
// missing or failing log replace openAuditLoggerFn themselves.
func UseTestAuditLog(path string, seed, dek []byte) {
	real := openAuditLoggerFn
	openAuditLoggerFn = func() (*audit.Logger, func(), error) {
		l, cleanup, err := real()
		if err == nil || os.Getenv("KEYLATCH_AUDIT_PATH") != "" {
			return l, cleanup, err
		}
		l, err = audit.Open(path, seed, dek)
		if err != nil {
			return nil, nil, err
		}
		return l, func() { _ = l.Close() }, nil
	}
}
