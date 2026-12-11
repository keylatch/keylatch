package cli

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"

	"github.com/keylatch/keylatch/internal/config"
	"github.com/keylatch/keylatch/internal/contained"
	"github.com/keylatch/keylatch/internal/doctor"
	"github.com/keylatch/keylatch/internal/llmcontext"
	"github.com/keylatch/keylatch/internal/paths"
	klruntime "github.com/keylatch/keylatch/internal/runtime"
	"github.com/spf13/cobra"
)

// doctorJSONV1 is the JSON schema v1 output shape for `keylatch doctor --json`.
//
// It embeds the existing doctor.Report so that consumers relying on the old
// JSON shape (OverallOK, Version, Platform, etc.) continue to work. The new
// v1 fields (_schema, exit, summary, operating_mode) are added alongside.
//
// Fields:
//   - _schema: always "v1" — stable schema identifier for consumers.
//   - exit: the exit code that the command produces (0, 1, or 2).
//   - summary: aggregate counts by status.
//   - operating_mode: resolved operating mode name.
//   - All doctor.Report fields preserved for backward compatibility.
type doctorJSONV1 struct {
	doctor.Report
	Schema        string          `json:"_schema"`
	Exit          int             `json:"exit"`
	Summary       doctorSummaryV1 `json:"summary"`
	OperatingMode string          `json:"operating_mode"`
}

// doctorSummaryV1 holds aggregate counts.
type doctorSummaryV1 struct {
	OK      int `json:"ok"`
	Warn    int `json:"warn"`
	Fail    int `json:"fail"`
	Skipped int `json:"skipped"`
}

// buildDoctorJSONV1 converts a doctor.Report to the v1 JSON shape.
func buildDoctorJSONV1(report doctor.Report, exitCode int) doctorJSONV1 {
	var summary doctorSummaryV1
	for _, s := range report.Checks {
		if s.Skipped {
			summary.Skipped++
		} else if !s.OK {
			summary.Fail++
		} else if s.Warn {
			summary.Warn++
		} else {
			summary.OK++
		}
	}

	// resolve operating mode for JSON output.
	operatingMode := resolveOperatingModeForDoctor()

	return doctorJSONV1{
		Report:        report,
		Schema:        "v1",
		Exit:          exitCode,
		Summary:       summary,
		OperatingMode: operatingMode,
	}
}

// resolveOperatingModeForDoctor reads the config and resolves the effective
// operating mode name for inclusion in doctor JSON output.
func resolveOperatingModeForDoctor() string {
	cfgPath := paths.Config(llmcontext.DefaultLookup)
	cfg, err := config.Load(cfgPath)
	if err != nil {
		cfg = config.Default()
	}
	resolved, resolveErr := klruntime.ResolveMode("", klruntime.OperatingMode(cfg.Mode))
	if resolveErr != nil {
		return "unknown"
	}
	return resolved.String()
}

// Doctor exit codes (local to this command — not global exitcode constants).
// Exit 0: all checks OK (warnings are informational only).
// Exit 1: warnings present but no blocking failures.
// Exit 2: at least one check has OK==false (blocking failure).
const (
	doctorExitOK       = 0
	doctorExitWarnings = 1
	doctorExitFailure  = 2
)

// newDoctorCmdImpl returns the fully-implemented `doctor` subcommand.
// NOT guarded by GuardLLMSession — doctor is diagnostic-only, value-free.
func newDoctorCmdImpl() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "doctor",
		Short: "Diagnose keylatch configuration and environment",
		Long: `Doctor runs a series of diagnostic checks and reports on the health of
your keylatch installation.

Exit codes:
  0 — all checks passed (warnings are informational only)
  1 — warnings present but no blocking failures
  2 — at least one check failed (blocking failure)`,
		RunE: func(c *cobra.Command, _ []string) error {
			jsonOut, _ := c.Flags().GetBool("json")
			verbose, _ := c.Flags().GetBool("verbose")
			redactPaths, _ := c.Flags().GetBool("redact-paths")
			quiet, _ := c.Flags().GetBool("quiet")
			categoryStr, _ := c.Flags().GetString("category")
			repair, _ := c.Flags().GetBool("fix")
			yes, _ := c.Flags().GetBool("yes")
			if showEnv, _ := c.Flags().GetBool("env"); showEnv {
				return delegate(c, newEnvCmd(), nil)
			}
			if showPaths, _ := c.Flags().GetBool("paths"); showPaths {
				return delegate(c, newPathsCmd(), nil)
			}
			if socketProbe, _ := c.Flags().GetBool("agent-socket-probe"); socketProbe {
				return runAgentSocketProbe(c.OutOrStdout(), jsonOut)
			}

			if agentsOnly, _ := c.Flags().GetBool("agents"); agentsOnly {
				driftDir := ""
				code, err := runDoctorAgents(c.OutOrStdout(), jsonOut, driftDir)
				if err != nil {
					return err
				}
				if code != 0 {
					return reported(code, nil)
				}
				return nil
			}

			if sandboxOnly, _ := c.Flags().GetBool("sandbox"); sandboxOnly {
				report := contained.Probe()
				if err := writeSandboxReport(c.OutOrStdout(), report, jsonOut); err != nil {
					return err
				}
				if code := sandboxExitCode(report); code != 0 {
					return reported(code, nil)
				}
				return nil
			}

			// --fix's per-check confirmation prompt
			// is written to stdout, which --quiet discards — without --yes
			// the prompt would be invisible while the process still blocks
			// on real stdin, looking like a hang. Fail fast with a usage
			// error instead of running anything.
			if repair && quiet && !yes {
				return NewUsageError("--fix --quiet requires --yes (no prompt can be shown in quiet mode)")
			}

			var categories []string
			if categoryStr != "" {
				for _, cat := range strings.Split(categoryStr, ",") {
					if t := strings.TrimSpace(cat); t != "" {
						categories = append(categories, t)
					}
				}
			}

			env := llmcontext.DefaultLookup
			report, err := doctor.Run(c.Context(), doctor.Options{
				JSON:        jsonOut,
				Verbose:     verbose || jsonOut, // JSON always shows all checks
				RedactPaths: redactPaths,
				Quiet:       quiet,
				Categories:  categories,
				Env:         env,
			})
			if err != nil {
				fmt.Fprintf(c.ErrOrStderr(), "doctor: %v\n", err)
				return reported(doctorExitFailure, err)
			}

			// --fix attempts the (currently narrow) set of safe,
			// idempotent automated repairs, then re-runs doctor so the
			// report/exit code reflect the post-repair state. The
			// --quiet-without---yes combination was already rejected above,
			// so the io.Discard branch below never has a pending prompt to
			// hide (yes is guaranteed true whenever quiet is true here).
			if repair && !quiet {
				fmt.Fprintln(c.OutOrStdout(), "Repair:")
				report = runDoctorRepair(c.Context(), c.OutOrStdout(), c.ErrOrStderr(), report, env, yes)
				fmt.Fprintln(c.OutOrStdout())
			} else if repair {
				report = runDoctorRepair(c.Context(), io.Discard, io.Discard, report, env, yes)
			}

			// Determine exit code (three-tier).
			// Exit 0: all checks OK with no warnings.
			// Exit 1: all checks OK but at least one warning.
			// Exit 2: at least one check has OK==false (blocking failure).
			exitCode := doctorExitOK
			if !report.OverallOK {
				exitCode = doctorExitFailure
			} else if report.HasWarnings {
				exitCode = doctorExitWarnings
			}

			if jsonOut {
				v1 := buildDoctorJSONV1(report, exitCode)
				b, marshalErr := json.MarshalIndent(v1, "", "  ")
				if marshalErr != nil {
					fmt.Fprintf(c.ErrOrStderr(), "doctor: marshal: %v\n", marshalErr)
					return reported(doctorExitFailure, marshalErr)
				}
				fmt.Fprintln(c.OutOrStdout(), string(b))
			} else if !quiet {
				printDoctorReport(c, report)
			}

			if exitCode != 0 {
				return reported(exitCode, nil)
			}
			return nil
		},
	}

	cmd.Flags().Bool("json", false, "output as JSON (v1 schema: _schema, exit, checks, summary)")
	cmd.Flags().Bool("verbose", false, "show all checks, including passing ones")
	cmd.Flags().Bool("redact-paths", false, "hash path values in output (for support bundles)")
	cmd.Flags().Bool("fix", false, "attempt automated repair for checks with a safe, idempotent fix (currently: moving and re-owning macOS keychain items); prints 'no automated repair' for everything else")
	cmd.Flags().Bool("yes", false, "skip the interactive confirmation prompt for --fix (required when combined with --quiet --fix)")
	cmd.Flags().Bool("quiet", false, "suppress table output; only exits with the appropriate code")
	cmd.Flags().String("category", "", "comma-separated list of categories to run (e.g. environment,backends)")
	cmd.Flags().Bool("agents", false, "report, for every supported agent harness, whether it is installed here and whether its Keylatch hook, MCP server and rules are in place")
	cmd.Flags().Bool("agent-socket-probe", false, "probe daemon socket reachability from this process; invoke through the harness shell tool")
	cmd.Flags().Bool("env", false, "list the environment variables Keylatch reads and the agent session signals it recognises")
	cmd.Flags().Bool("paths", false, "show the well-known Keylatch paths")
	cmd.Flags().Bool("sandbox", false, "report what this host lets the contained runtime do: namespaces, Landlock, seccomp and cgroups")
	cmd.MarkFlagsMutuallyExclusive("agents", "agent-socket-probe", "sandbox")
	cmd.AddCommand(newDoctorVMCmd())
	// NOTE: --connection flag for gateway scoping is deferred.

	return cmd
}

// sectionTitle maps section identifiers to display titles.
var sectionTitle = map[string]string{
	"environment": "Environment",
	"daemon":      "Daemon",
	"backends":    "Backends",
	"external":    "External Stores",
	"providers":   "Providers",
}

// sectionDisplayOrder defines the canonical order sections appear in output.
// "external" appears after "backends" so PM CLI checks follow credential-store checks.
var sectionDisplayOrder = []string{"environment", "daemon", "backends", "external", "providers"}

// printDoctorReport renders a section-grouped human-readable doctor report.
func printDoctorReport(c *cobra.Command, report doctor.Report) {
	w := c.OutOrStdout()
	fmt.Fprintf(w, "keylatch doctor — version=%s platform=%s\n", report.Version, report.Platform)

	if report.LLMSession {
		fmt.Fprintf(w, "\n  [WARN] LLM session detected: %s\n", strings.Join(report.LLMReasons, ", "))
	}

	// Group checks by section for display.
	bySection := make(map[string][]doctor.Status)
	var unsectioned []doctor.Status
	for _, s := range report.Checks {
		if s.Section == "" {
			unsectioned = append(unsectioned, s)
			continue
		}
		bySection[s.Section] = append(bySection[s.Section], s)
	}

	sep := strings.Repeat("─", 37) // ─────────────────────────────────────

	printed := false
	for _, sec := range sectionDisplayOrder {
		checks, ok := bySection[sec]
		if !ok {
			continue
		}
		fmt.Fprintln(w)
		title := sectionTitle[sec]
		if title == "" {
			title = sec
		}
		fmt.Fprintf(w, "  %s\n", title)
		fmt.Fprintf(w, "  %s\n", sep)
		for _, s := range checks {
			printStatusLine(w, s)
		}
		printed = true
	}

	// Fallback: checks with no section (shouldn't happen in practice).
	if len(unsectioned) > 0 {
		fmt.Fprintln(w)
		fmt.Fprintf(w, "  Other\n")
		fmt.Fprintf(w, "  %s\n", sep)
		for _, s := range unsectioned {
			printStatusLine(w, s)
		}
		printed = true
	}
	_ = printed

	// Summary line.
	fmt.Fprintln(w)
	failures := 0
	warnings := 0
	for _, s := range report.Checks {
		if !s.OK {
			failures++
		} else if s.Warn {
			warnings++
		}
	}

	switch {
	case failures > 0 && warnings > 0:
		fmt.Fprintf(w, "Overall: %d failure(s), %d warning(s)\n", failures, warnings)
		fmt.Fprintln(w, "Exit code: 2 (blocking failures present)")
	case failures > 0:
		fmt.Fprintf(w, "Overall: %d failure(s)\n", failures)
		fmt.Fprintln(w, "Exit code: 2 (blocking failures present)")
	case warnings > 0:
		fmt.Fprintf(w, "Overall: %d warning(s)\n", warnings)
		fmt.Fprintln(w, "Exit code: 1 (warnings only)")
	default:
		fmt.Fprintln(w, "Overall: OK")
	}
}

// printStatusLine writes a single check line (and optional fix line) to w.
func printStatusLine(w interface{ Write([]byte) (int, error) }, s doctor.Status) {
	icon := "[ ok ]"
	if s.Skipped {
		icon = "[skip]"
	} else if !s.OK {
		icon = "[FAIL]"
	} else if s.Warn {
		icon = "[warn]"
	}
	fmt.Fprintf(w, "  %s %s: %s\n", icon, s.Name, s.Detail)
	if s.Fix != "" && (!s.OK || s.Warn) {
		fmt.Fprintf(w, "         fix: %s\n", s.Fix)
	}
}
