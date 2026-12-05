package backend

import (
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"sync"

	"github.com/keylatch/keylatch/internal/manifest"
)

// AllowUnsupportedEnv names the backends the operator opts into although the
// support manifest does not enable them: a comma-separated list of backend names.
const AllowUnsupportedEnv = "KEYLATCH_ALLOW_UNSUPPORTED_BACKEND"

// ErrUnsupportedBackend marks a backend the support manifest does not enable
// and the operator has not opted into.
var ErrUnsupportedBackend = errors.New("backend not supported")

// UnsupportedError is returned by CheckSupported for a backend that is not enabled.
type UnsupportedError struct {
	Name      string
	Status    manifest.Status
	Supported []string
	// OptIn is true when the backend may be opened through AllowUnsupportedEnv.
	OptIn bool
}

func (e *UnsupportedError) Error() string {
	if !e.OptIn {
		return fmt.Sprintf("backend %q is not supported (%s) and cannot be enabled. Supported managers: %s. To move off it, see %s",
			e.Name, e.Status, strings.Join(e.Supported, ", "), MigrationDoc(e.Name, false))
	}
	return fmt.Sprintf("backend %q is not supported (%s). Supported managers: %s. "+
		"To keep using it for now, set %s=%s in the environment of every keylatch process, including a gateway service; to move off it, see %s",
		e.Name, e.Status, strings.Join(e.Supported, ", "), AllowUnsupportedEnv, e.Name, MigrationDoc(e.Name, true))
}

// MigrationDoc is the page that explains how to move off a backend; optIn says
// whether the manifest lets the operator keep it through AllowUnsupportedEnv.
func MigrationDoc(_ string, optIn bool) string {
	const doc = "docs/backends/moving-off-file.md"
	switch {
	case !optIn:
		return doc + "#backends-that-cannot-be-enabled"
	}
	return doc + "#backends-that-are-not-in-this-release"
}

// OptInEnvValue is the opt-in list of this process reduced to the backends the
// manifest lets an operator opt into, for a service definition that must carry
// the opt-in the process was started with. It is empty when none applies.
func OptInEnvValue() string {
	var kept []string
	for _, item := range strings.Split(os.Getenv(AllowUnsupportedEnv), ",") {
		name, ok := CanonicalName(strings.TrimSpace(item))
		if ok && OptInAllowed(name) && !slices.Contains(kept, name) {
			kept = append(kept, name)
		}
	}
	return strings.Join(kept, ",")
}

// Is also matches ErrUnavailable for a backend that cannot be enabled, as its
// factory refused it before, so callers keep their unavailable handling.
func (e *UnsupportedError) Is(target error) bool {
	return target == ErrUnsupportedBackend || (!e.OptIn && target == ErrUnavailable)
}

// SupportedManagers lists the manager backends with Supported status, in manifest order.
func SupportedManagers() []string {
	return managers(func(e manifest.Entry) bool { return e.Status == manifest.Supported })
}

// SelectableManagers lists every manager backend a user can choose (Supported and
// Preview), in manifest order.
func SelectableManagers() []string {
	m := manifest.Current()
	return managers(func(e manifest.Entry) bool { return m.Enabled(e.ID) })
}

func managers(keep func(manifest.Entry) bool) []string {
	var ids []string
	for _, e := range manifest.Current().ByCategory(manifest.CategoryManager) {
		if keep(e) {
			ids = append(ids, e.ID)
		}
	}
	return ids
}

// warnOut receives the opt-in notice; tests replace it.
//
//nolint:gochecknoglobals
var (
	warnOut  io.Writer = os.Stderr
	warnedMu sync.Mutex
	warned   = map[string]bool{}
)

// CheckSupported is the one gate every backend open goes through. name must be
// canonical. A backend the manifest enables passes; one marked OptIn passes
// only when the process environment's AllowUnsupportedEnv names it, and then the notice
// says what is unproven. It reads the process environment, not an injected
// lookup, so no caller can grant the opt-in on someone else's behalf.
func CheckSupported(name string) error {
	if err := checkRemoved(name); err != nil {
		return err
	}
	if err := checkNotInRelease(name); err != nil {
		return err
	}
	m := manifest.Current()
	if m.Enabled(name) {
		return nil
	}
	entry, tracked := m.Lookup(name)
	status := manifest.Unavailable
	if tracked {
		status = entry.Status
	}
	allowed := m.OptInAllowed(name)
	if allowed && optedIn(name, os.Getenv(AllowUnsupportedEnv)) {
		warnUnsupported(name, status, entry.Note)
		return nil
	}
	return &UnsupportedError{Name: name, Status: status, Supported: SupportedManagers(), OptIn: allowed}
}

// OptedIn reports whether name (canonical) may be opened and the process
// environment opts into it.
func OptedIn(name string) bool {
	return manifest.Current().OptInAllowed(name) && optedIn(name, os.Getenv(AllowUnsupportedEnv))
}

// OptInAllowed reports whether the manifest lets an operator opt into name.
func OptInAllowed(name string) bool { return manifest.Current().OptInAllowed(name) }

func optedIn(name, list string) bool {
	for _, item := range strings.Split(list, ",") {
		if canonical, ok := CanonicalName(strings.TrimSpace(item)); ok && canonical == name {
			return true
		}
	}
	return false
}

func warnUnsupported(name string, status manifest.Status, note string) {
	warnedMu.Lock()
	defer warnedMu.Unlock()
	if warned[name] {
		return
	}
	warned[name] = true
	if note == "" {
		note = "not tracked by the support manifest"
	}
	fmt.Fprintf(warnOut, "keylatch: using backend %q, which is not supported (%s; opted in with %s). Unproven: %s. Supported managers: %s\n",
		name, status, AllowUnsupportedEnv, note, strings.Join(SupportedManagers(), ", "))
}
