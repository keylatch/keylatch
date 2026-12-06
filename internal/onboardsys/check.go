package onboardsys

import (
	"context"

	"github.com/keylatch/keylatch/internal/doctor"
	"github.com/keylatch/keylatch/internal/onboarding"
)

// Problem is one failed or warned check with the command that fixes it.
type Problem struct {
	Name   string `json:"name"`
	Detail string `json:"detail"`
	Fix    string `json:"fix,omitempty"`
	Warn   bool   `json:"warn,omitempty"`
}

// Check is the doctor summary the wizard shows.
type Check struct {
	Healthy  bool      `json:"healthy"`
	Passed   int       `json:"passed"`
	Total    int       `json:"total"`
	Problems []Problem `json:"problems"`
}

// RunCheck runs doctor and keeps only what failed, with paths redacted.
func (s *System) RunCheck(ctx context.Context) (Check, error) {
	report, err := doctor.Run(ctx, doctor.Options{Env: s.lookup(), RedactPaths: true, Quiet: true})
	if err != nil {
		return Check{}, onboarding.ErrCheckFailed.With(err)
	}
	c := Check{Healthy: report.OverallOK, Problems: []Problem{}}
	for _, st := range report.Checks {
		if st.Skipped {
			continue
		}
		c.Total++
		if st.OK && !st.Warn {
			c.Passed++
			continue
		}
		c.Problems = append(c.Problems, Problem{Name: st.Name, Detail: st.Detail, Fix: st.Fix, Warn: st.OK && st.Warn})
	}
	return c, nil
}
