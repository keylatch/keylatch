package cli

import (
	"context"

	"github.com/keylatch/keylatch/internal/audit"
)

// RecordAuditEvent writes an event to the audit log for the UI server, which acts for a person at a window; a log that cannot be opened loses the event.
func RecordAuditEvent(ctx context.Context, ev audit.Event) { recordEvent(ctx, ev) }
