package cli

// audit_cmd.go implements the `keylatch audit` CLI command.

import (
	"bytes"
	"errors"
	"fmt"
	"os"

	"github.com/keylatch/keylatch/internal/audit"
	"github.com/keylatch/keylatch/internal/audit/salt"
	"github.com/keylatch/keylatch/internal/crypto/keyring"
	"github.com/keylatch/keylatch/internal/paths"
)

// OpenAuditLogger opens the audit logger using the environment config.
// auditDEK is loaded from the keyring via TTY or stdin pipe (not env var). The
// returned function closes the log and zeroes the key.
func OpenAuditLogger() (*audit.Logger, func(), error) {
	auditPath := paths.Audit(os.Getenv)
	saltPath := paths.AuditSalt(os.Getenv)

	// Ensure parent directory.
	auditDir := paths.ConfigDir(os.Getenv)
	if err := os.MkdirAll(auditDir, 0o700); err != nil {
		return nil, nil, fmt.Errorf("audit: mkdir config dir: %w", err)
	}

	saltBytes, err := salt.LoadOrCreate(saltPath)
	if err != nil {
		return nil, nil, fmt.Errorf("audit: load salt: %w", err)
	}

	keys, err := loadAuditKeyMaterial(saltBytes, true)
	if err != nil {
		return nil, nil, fmt.Errorf("audit: load keys: %w", err)
	}

	l, err := audit.Open(auditPath, keys.seed, keys.dek)
	if err != nil {
		keys.zero()
		return nil, nil, fmt.Errorf("audit: open: %w", err)
	}
	l.AddReadKeys(keys.older...)
	l.SetRetainFiles(auditRetainFiles())
	l.SetAnchorSink(audit.OSLogAnchor)

	cleanup := func() {
		_ = l.Close()
		keys.zero()
	}
	return l, cleanup, nil
}

// openAuditLoggerFn opens the audit log for commands that serve or change
// secrets; replaced in tests.
var openAuditLoggerFn = OpenAuditLogger

// requireAuditLogger opens the audit log for a command that serves or
// changes secrets. Such commands refuse to run without an audit trail.
func requireAuditLogger(command string) (*audit.Logger, func(), error) {
	l, cleanup, err := openAuditLoggerFn()
	var unsafeDir *audit.UnsafeDirError
	if errors.As(err, &unsafeDir) {
		return nil, nil, NewSecurityBlock("%s: the audit log cannot be opened: %v. Keylatch does not serve or change secrets without an audit trail. Run `chmod 0700 %s`, then retry.", command, err, unsafeDir.Dir)
	}
	if err != nil {
		return nil, nil, NewSecurityBlock("%s: the audit log cannot be opened (%v). Keylatch does not serve or change secrets without an audit trail. Run `keylatch setup --non-interactive --vault <1password|bitwarden>`, then retry.", command, err)
	}
	return l, cleanup, nil
}

func retiredDEKs(kr *keyring.Keyring, activeTerm int) [][]byte {
	var out [][]byte
	for t := activeTerm - 1; t >= 1; t-- {
		if dek, err := kr.DEKForTerm(t); err == nil {
			out = append(out, bytes.Clone(dek))
		}
	}
	return out
}
