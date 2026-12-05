package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/keylatch/keylatch/internal/audit"
	"github.com/keylatch/keylatch/internal/audit/salt"
	"github.com/keylatch/keylatch/internal/brokerapi"
	"github.com/keylatch/keylatch/internal/exitcode"
	"github.com/keylatch/keylatch/internal/llmcontext"
	"github.com/keylatch/keylatch/internal/paths"
	"github.com/spf13/cobra"
)

// auditKeysForRead loads the chain seed and DEKs for commands that only read
// the log.
func auditKeysForRead(command string) (*auditKeys, error) {
	saltBytes, err := salt.LoadOrCreate(paths.AuditSalt(os.Getenv))
	if err != nil {
		return nil, fmt.Errorf("%s: load salt: %w", command, err)
	}
	keys, err := loadAuditKeyMaterial(saltBytes, false)
	if err != nil {
		return nil, fmt.Errorf("%s: load keys: %w", command, err)
	}
	return keys, nil
}

func newAuditVerifyCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "verify",
		Short: "Verify the audit chain, and optionally that an anchor appears in it",
		Long: `Verify the HMAC chain of the audit log. With --anchor <file>, also check that the
sequence number and hash recorded by 'keylatch audit tail --json' appear in the
log: a log truncated after the anchor was taken fails.

A log shortened by 'audit export --prune' starts after a prune checkpoint kept
beside it (audit.log.pruned); verify reports the sequence number the prune
reached. A log that starts after seq 1 without a matching checkpoint fails.`,
		Args: cobra.NoArgs,
		RunE: func(c *cobra.Command, _ []string) error {
			var keys *auditKeys
			var report audit.ChainReport
			var err error
			auditPath := paths.Audit(os.Getenv)
			if brokerStoreActive(llmcontext.DefaultLookup) {
				if c.Flags().Changed("anchor") {
					return NewUsageError("audit verify --anchor is not available with the system broker: the broker holds the audit log and a user cannot check an anchor against it")
				}
				if report, err = brokerAuditVerify(); err != nil {
					return err
				}
			} else {
				if keys, err = auditKeysForRead("audit verify"); err != nil {
					return err
				}
				defer keys.zero()
				if report, err = audit.VerifyChain(auditPath, keys.seed, nil); err != nil {
					return fmt.Errorf("audit verify: %w", err)
				}
			}
			result := map[string]any{"total_lines": report.TotalLines, "verified": report.Verified, "chain_ok": report.FirstBadLine == 0}
			if report.PrunedThrough > 0 {
				result["starts_after_prune_seq"] = report.PrunedThrough
			}
			var failure error
			if report.FirstBadLine > 0 {
				result["first_bad_line"], result["reason"] = report.FirstBadLine, report.FirstBadReason
				failure = fmt.Errorf("audit chain integrity failure at line %d: %s", report.FirstBadLine, report.FirstBadReason)
			}

			if anchorPath, _ := c.Flags().GetString("anchor"); anchorPath != "" && failure == nil {
				anchor, aerr := readAnchorFile(anchorPath)
				if aerr == nil {
					aerr = audit.VerifyAnchor(auditPath, keys.seed, anchor)
				}
				result["anchor_ok"] = aerr == nil
				if aerr != nil {
					result["anchor_error"] = aerr.Error()
					failure = fmt.Errorf("audit anchor check failed: %w", aerr)
				}
			}

			if asJSON, _ := c.Flags().GetBool("json"); asJSON {
				_ = json.NewEncoder(c.OutOrStdout()).Encode(result)
			} else {
				w := c.OutOrStdout()
				fmt.Fprintf(w, "total_lines: %d\nverified: %d\n", report.TotalLines, report.Verified)
				if report.PrunedThrough > 0 {
					fmt.Fprintf(w, "starts_after_prune: seq %d\n", report.PrunedThrough)
				}
				if failure == nil {
					fmt.Fprintln(w, "chain_ok: true")
				}
				if ok, present := result["anchor_ok"].(bool); present && ok {
					fmt.Fprintln(w, "anchor_ok: true")
				}
			}
			return failure
		},
	}
	cmd.Flags().String("anchor", "", "file holding the output of 'audit tail --json' to check against the log")
	cmd.Flags().Bool("json", false, "output the result as JSON")
	return cmd
}

func readAnchorFile(path string) (audit.Head, error) {
	data, err := os.ReadFile(path) //nolint:gosec // G304: the anchor file the operator named
	if err != nil {
		return audit.Head{}, fmt.Errorf("read anchor: %w", err)
	}
	var h audit.Head
	if err := json.Unmarshal(data, &h); err != nil {
		return audit.Head{}, fmt.Errorf("parse anchor: %w", err)
	}
	if h.Seq < 1 || h.Hash == "" {
		return audit.Head{}, errors.New("anchor names no entry")
	}
	return h, nil
}

// exportFromBroker collects the caller's own events in the range from the
// broker. The broker answers with the newest events, up to its limit for one
// request; a range that holds more is cut and the caller is told.
func exportFromBroker(stderr io.Writer, opts audit.ExportOpts) ([]audit.ExportedEvent, error) {
	events, truncated, err := brokerAuditEvents(brokerapi.MaxAuditEvents, opts.Since)
	if err != nil {
		return nil, err
	}
	if truncated || len(events) == brokerapi.MaxAuditEvents {
		fmt.Fprintf(stderr, "audit export: the broker returns at most the newest %d events of a range; narrow --since to see earlier ones\n", brokerapi.MaxAuditEvents)
	}
	var out []audit.ExportedEvent
	for _, e := range events {
		if opts.Until.IsZero() || !e.Timestamp.After(opts.Until) {
			out = append(out, audit.ExportedEvent{Event: e})
		}
	}
	return out, nil
}

func newAuditExportCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "export",
		Short: "Export audit events as JSON Lines, verifying the chain on the way",
		Long: `Write the audit events in a time range as JSON Lines. Every line holds the
event (names and counters, never values) with its file, sequence number and chain
hash. The chain of each log file that can hold events in the range is verified
first and nothing is written when it fails. Blocked in LLM sessions.`,
		Args: cobra.NoArgs,
		RunE: func(c *cobra.Command, _ []string) error {
			if llmcontext.IsLLMSession(llmcontext.DefaultLookup) {
				return NewSecurityBlock("audit export is blocked in LLM sessions")
			}
			format, _ := c.Flags().GetString("format")
			if format != "jsonl" {
				return withExitCode(exitcode.UserError, fmt.Errorf("audit export: unsupported --format %q (only jsonl)", format))
			}
			var opts audit.ExportOpts
			for flag, dst := range map[string]*time.Time{"since": &opts.Since, "until": &opts.Until} {
				v, _ := c.Flags().GetString(flag)
				if v == "" {
					continue
				}
				t, err := time.Parse(time.RFC3339, v)
				if err != nil {
					return withExitCode(exitcode.UserError, fmt.Errorf("audit export: --%s must be RFC3339: %w", flag, err))
				}
				*dst = t
			}

			var events []audit.ExportedEvent
			var err error
			if brokerStoreActive(llmcontext.DefaultLookup) {
				if events, err = exportFromBroker(c.ErrOrStderr(), opts); err != nil {
					return err
				}
			} else {
				keys, err := auditKeysForRead("audit export")
				if err != nil {
					return err
				}
				defer keys.zero()
				if events, err = audit.Export(paths.Audit(os.Getenv), keys.seed, keys.dek, keys.older, opts); err != nil {
					return fmt.Errorf("audit export: %w", err)
				}
			}

			out := c.OutOrStdout()
			if path, _ := c.Flags().GetString("output"); path != "" {
				f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600) //nolint:gosec // G304: the output file the operator named
				if err != nil {
					return fmt.Errorf("audit export: %w", err)
				}
				defer f.Close() //nolint:errcheck // flushed by the writes below
				out = f
			}
			enc := json.NewEncoder(out)
			for _, e := range events {
				if err := enc.Encode(e); err != nil {
					return fmt.Errorf("audit export: %w", err)
				}
			}
			return nil
		},
	}
	cmd.Flags().String("since", "", "first event time to export (RFC3339)")
	cmd.Flags().String("until", "", "last event time to export (RFC3339)")
	cmd.Flags().String("format", "jsonl", "output format (jsonl)")
	cmd.Flags().String("output", "", "write to this file (mode 0600) instead of stdout")
	return cmd
}
