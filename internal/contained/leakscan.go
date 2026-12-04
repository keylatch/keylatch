package contained

import (
	"os"

	"github.com/keylatch/keylatch/internal/redactor"
)

// prepareScan records the project before a run, as the process that calls it,
// which acts as the caller: what that account cannot read it says it could not,
// and a scan of it is reported unavailable, never skipped. The string is why.
func prepareScan(plan *redactor.LeadPlan, project string) (*redactor.Snapshot, string) {
	if plan == nil {
		return nil, ""
	}
	if _, err := os.Stat(project); err != nil {
		return nil, err.Error()
	}
	before, err := redactor.TakeSnapshot(project)
	if err != nil {
		return nil, err.Error()
	}
	return before, ""
}

// finishScan looks at what the run changed and reports it; without a record to
// compare with, the report says the scan was unavailable and why.
func finishScan(plan *redactor.LeadPlan, before *redactor.Snapshot, why string) *redactor.LeadReport {
	if plan == nil {
		return nil
	}
	if before == nil {
		if why == "" {
			why = "the project was not recorded before the run"
		}
		return &redactor.LeadReport{Unavailable: why}
	}
	rep := redactor.LeadScan(*plan, before)
	return &rep
}
