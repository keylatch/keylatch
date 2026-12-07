package cli

import (
	"context"

	"github.com/keylatch/keylatch/internal/audit"
)

// RecordAuditEvent writes an event to the audit log for the UI server and reports a log that cannot be opened or written.
func RecordAuditEvent(ctx context.Context, ev audit.Event) error {
	l, cleanup, err := openAuditLoggerFn()
	if err != nil {
		return err
	}
	defer cleanup()
	return l.Log(ctx, ev)
}
