package cli

import (
	"context"
	"fmt"
	"io"
	"strings"

	"github.com/keylatch/keylatch/internal/doctor"
	"github.com/keylatch/keylatch/internal/llmcontext"
)

// repairableChecks maps the doctor check Names with a safe, idempotent
// automated repair to the prompt that asks for confirmation. Deliberately
// narrow: many failure classes (missing bootstrap, wrong backend selected, an
// external CLI not installed) have no safe automated fix, and "repairing"
// them would mean guessing user intent.
var repairableChecks = map[string]string{}

// repairs runs the repair of one check; the keys match repairableChecks.
var repairs = map[string]func(ctx context.Context, stdout, stderr io.Writer, env llmcontext.Lookup) error{}

// runDoctorRepair implements `keylatch doctor --fix`: it runs the repairs of
// repairableChecks and prints the check's own Fix hint for everything else.
// yes=true skips the per-check confirmation prompt. When anything was
// repaired, doctor runs again so the caller sees the state after the repair.
func runDoctorRepair(ctx context.Context, stdout, stderr io.Writer, report doctor.Report, env llmcontext.Lookup, yes bool) doctor.Report {
	var anyRepaired bool
	for _, s := range report.Checks {
		if s.OK && !s.Warn {
			continue
		}
		prompt, repairable := repairableChecks[s.Name]
		if !repairable {
			if s.Fix != "" {
				fmt.Fprintf(stdout, "  [no automated repair] %s: run: %s\n", s.Name, s.Fix)
			} else {
				fmt.Fprintf(stdout, "  [no automated repair] %s\n", s.Name)
			}
			continue
		}
		if !yes {
			fmt.Fprintf(stdout, "%s [y/N]: ", prompt)
			ans := strings.ToLower(strings.TrimSpace(readLine()))
			if ans != "y" && ans != "yes" {
				fmt.Fprintf(stdout, "  skipped %s (not confirmed; pass --yes to skip this prompt)\n", s.Name)
				continue
			}
		}
		if err := repairs[s.Name](ctx, stdout, stderr, env); err != nil {
			fmt.Fprintf(stderr, "  repair %s failed: %v\n", s.Name, err)
			continue
		}
		fmt.Fprintf(stdout, "  repaired %s\n", s.Name)
		anyRepaired = true
	}
	if !anyRepaired {
		return report
	}
	fresh, err := doctor.Run(ctx, doctor.Options{Verbose: true, Env: env})
	if err != nil {
		fmt.Fprintf(stderr, "  doctor: re-check after repair failed: %v\n", err)
		return report
	}
	return fresh
}
