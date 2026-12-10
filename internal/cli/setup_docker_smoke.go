//go:build dockersmoke

package cli

import (
	"errors"
	"os"
	"regexp"

	"github.com/keylatch/keylatch/internal/dockersetup"
	"github.com/keylatch/keylatch/internal/onboarding"
)

var (
	smokeNameRE  = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]*$`)
	smokeImageRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._/:@-]*$`)
)

// adjustDockerStack lets the end-to-end test name its own resources, image and
// extra compose file. It is compiled only into the test binary built with the
// dockersmoke tag, never into a release.
func adjustDockerStack(st *dockersetup.Stack) error {
	if v := os.Getenv("KEYLATCH_SMOKE_PROJECT"); v != "" {
		st.Project = v
	}
	if v := os.Getenv("KEYLATCH_SMOKE_IMAGE"); v != "" {
		st.Image = v
	}
	st.ProbeImage = os.Getenv("KEYLATCH_SMOKE_PROBE_IMAGE")
	st.ExtraFile = os.Getenv("KEYLATCH_SMOKE_COMPOSE")
	if !smokeNameRE.MatchString(st.Project) || !smokeImageRE.MatchString(st.Image) ||
		(st.ProbeImage != "" && !smokeImageRE.MatchString(st.ProbeImage)) {
		return onboarding.ErrSetupFlag.With(errors.New("a KEYLATCH_SMOKE_ value is not valid"))
	}
	return nil
}
