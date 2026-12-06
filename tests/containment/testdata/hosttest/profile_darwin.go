package hosttest

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/keylatch/keylatch/internal/contained"
)

// ProfileInForce renders the Seatbelt profile a run of this sandbox gets, for a failure log.
func (h *HostSandbox) ProfileInForce(t *testing.T) string {
	t.Helper()
	spec := h.spec(t, nil, 3128, h.Probe)
	for _, d := range []string{"home", "tmp"} {
		if err := os.MkdirAll(filepath.Join(spec.RootDir, d), 0o700); err != nil {
			return err.Error()
		}
	}
	profile, err := contained.SeatbeltProfileFor(spec)
	if err != nil {
		return err.Error()
	}
	return profile
}
