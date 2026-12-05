package backend

import (
	"fmt"
	"strings"
)

// removedBackends maps the names of backends that no longer exist to their
// canonical name. Their vendor CLI sessions are directly callable by an agent,
// so Keylatch cannot broker them. The names still resolve so that every gate
// refuses a stale config with RemovedError instead of "unknown backend".
var removedBackends = map[string]string{
	"keeper":      "keeper",
	"lastpass":    "lastpass",
	"proton-pass": "proton-pass",
	"protonpass":  "proton-pass",
}

// RemovedError is returned for a configured backend that Keylatch removed.
type RemovedError struct {
	Name      string
	Supported []string
}

func (e *RemovedError) Error() string {
	return fmt.Sprintf("backend %q was removed because its vendor CLI session can be called directly by an agent, so Keylatch cannot broker it. Pick a supported manager instead (%s). To move off it, see %s",
		e.Name, strings.Join(e.Supported, ", "), MigrationDoc(e.Name, false))
}

// Is keeps callers that handle ErrUnsupportedBackend or ErrUnavailable working.
func (e *RemovedError) Is(target error) bool {
	return target == ErrUnsupportedBackend || target == ErrUnavailable
}

// checkRemoved returns a RemovedError when name (canonical) is a removed backend.
func checkRemoved(name string) error {
	if _, ok := removedBackends[name]; ok {
		return &RemovedError{Name: name, Supported: SupportedManagers()}
	}
	return nil
}
