package backend

import (
	"fmt"
	"strings"
)

// NotInReleaseError is returned for a backend that only an experimental build
// contains.
type NotInReleaseError struct {
	Name      string
	Supported []string
}

func (e *NotInReleaseError) Error() string {
	return fmt.Sprintf("backend %q is not in this release. Move your secrets to one of %s with `keylatch setup vault`, then select it. See docs/vaults/index.md",
		e.Name, strings.Join(e.Supported, ", "))
}

// Is keeps callers that handle ErrUnsupportedBackend or ErrUnavailable working.
func (e *NotInReleaseError) Is(target error) bool {
	return target == ErrUnsupportedBackend || target == ErrUnavailable
}

// checkNotInRelease returns a NotInReleaseError when name (canonical) is a
// backend this build does not contain.
func checkNotInRelease(name string) error {
	for _, canonical := range notInRelease {
		if canonical == name {
			return &NotInReleaseError{Name: name, Supported: SupportedManagers()}
		}
	}
	return nil
}
