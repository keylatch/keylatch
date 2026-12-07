package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"

	"github.com/keylatch/keylatch/internal/audit"
	"github.com/keylatch/keylatch/internal/configbackup"
	"github.com/keylatch/keylatch/internal/llmcontext"
	"github.com/keylatch/keylatch/internal/presence"
	"github.com/spf13/cobra"
)

// valueArchiveMessage is the documented refusal for an archive written by
// the old value export (docs/backup.md, docs/cli-reference.md).
const valueArchiveMessage = "restore: %s is an old backup of secret values, which keylatch no longer reads. " +
	"Secret values come back from your vault itself, through its own export or history; " +
	"docs/backup.md says where each recovers from. Nothing was written."

// restoreResult is what `restore --json` prints.
type restoreResult struct {
	Archive string                `json:"archive"`
	DryRun  bool                  `json:"dry_run"`
	Applied bool                  `json:"applied"`
	Changes []configbackup.Change `json:"changes"`
	Counts  map[string]int        `json:"counts"`
}

// newRestoreCmd returns the `keylatch config restore` subcommand.
func newRestoreCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "restore <archive>",
		Short: "Restore keylatch's configuration from a backup",
		Long: `restore puts back a configuration backup written by 'keylatch config backup'. It
replaces settings, policy, grants, custom secret registrations, actors, provider
templates and gateway settings, so a human approves it at a terminal.

Every file is checked before anything is written: the format version, the
allowlist, the SHA-256 manifest, path traversal and the content of each file.
On any error nothing is written. --dry-run shows the changes against the
current configuration and writes nothing.

Policy documents are replaced as a set. With the system broker installed the
policy lives in the broker: the rules and documents of the backup are sent to it
and the broker signs them after you approve (your system password or Touch ID),
the rest is restored as usual. config.json keeps this machine's own credential
references. Secret
values are not part of a backup: run 'keylatch setup vault' and
'keylatch gateway up' again on a new machine.

An old backup of secret values (from earlier versions of 'keylatch config backup') is
refused. Recover secret values from your vault; see docs/backup.md.`,
		Args: cobra.ExactArgs(1),
		RunE: func(c *cobra.Command, args []string) error {
			env := llmcontext.DefaultLookup
			if llmcontext.IsLLMSession(env) {
				return NewSecurityBlock("restore is blocked in LLM sessions: it replaces policy, grants and gateway settings; detected via: %s",
					strings.Join(llmcontext.Reasons(env), ", "))
			}
			dryRun, _ := c.Flags().GetBool("dry-run")
			asJSON, _ := c.Flags().GetBool("json")
			src := args[0]

			archive, err := configbackup.ReadFile(src)
			switch {
			case errors.Is(err, configbackup.ErrValueArchive):
				return NewUsageError(valueArchiveMessage, src)
			case err != nil:
				return NewUsageError("restore: %v. Nothing was written.", err)
			}
			layout := configbackup.LayoutFor(env)
			var push *brokerPolicyPush
			if brokerInstalled(env) {
				// The broker keeps the policy: its documents are sent there, and
				// this user's own policy directories are not touched.
				var local []configbackup.File
				incoming := map[string][]byte{}
				for _, f := range archive.Files {
					if !configbackup.PolicyEntry(f.Name) {
						local = append(local, f)
						continue
					}
					if err := configbackup.CheckEntry(f); err != nil {
						return NewUsageError("restore: %v. Nothing was written.", err)
					}
					incoming[f.Name] = f.Data
				}
				archive.Files = local
				delete(layout.Paths, configbackup.SlotPolicyDir)
				delete(layout.Paths, configbackup.SlotRules)
				if len(incoming) > 0 {
					if push, err = planBrokerPolicy(env, incoming); err != nil {
						return err
					}
				}
			}
			plan, err := configbackup.PlanRestore(archive, layout)
			if err != nil {
				return NewUsageError("restore: %v. Nothing was written.", err)
			}

			changes := plan.Changes
			pending := plan.Pending()
			if push != nil {
				changes = append(append([]configbackup.Change{}, changes...), push.changes...)
				sort.SliceStable(changes, func(i, j int) bool { return changes[i].Name < changes[j].Name })
				pending = pending || push.pending()
			}
			counts := countChanges(changes)
			res := restoreResult{Archive: src, DryRun: dryRun, Changes: changes, Counts: counts}
			summary := restoreSummary(changes)
			if !asJSON {
				fmt.Fprintf(c.OutOrStdout(), "Changes from %s (keylatch %s, %s):\n%s\n",
					src, archive.Manifest.KeylatchVersion, archive.Manifest.CreatedAt, summary)
			}
			if dryRun || !pending {
				if !asJSON {
					if !pending {
						fmt.Fprintln(c.OutOrStdout(), "restore: the configuration already matches the backup; nothing to do")
					} else {
						fmt.Fprintln(c.OutOrStdout(), "restore: dry run, nothing was written")
					}
				}
				return printRestoreJSON(c, asJSON, res)
			}

			if (push != nil && push.pending()) || plan.Pending() {
				if err := requireAuditReady("restore"); err != nil {
					return err
				}
			}
			if push != nil && push.pending() {
				state, err := brokerAcceptFiles(env, "restore", push.files, push.base)
				if err != nil {
					return err
				}
				if !asJSON {
					fmt.Fprintf(c.OutOrStdout(), "restore: the broker accepted the policy (%s)\n", state)
				}
			}
			if plan.Pending() {
				proof, err := requirePresence(c.Context(), presence.ActionConfigRestore,
					"Restore keylatch configuration from %s: %d added, %d updated, %d removed:\n%s",
					src, counts[configbackup.ChangeAdd], counts[configbackup.ChangeUpdate], counts[configbackup.ChangeRemove], summary)
				if err != nil {
					return err
				}
				if err := plan.Apply(); err != nil {
					logRecordLoss("config.restore", recordConfigRestore(c.Context(), false, proof.Digest, counts))
					return NewInternalError("restore: %v", err)
				}
				if err := recordConfigRestore(c.Context(), true, proof.Digest, counts); err != nil {
					return unrecordedChange("the configuration was restored", err)
				}
			}
			res.Applied = true
			if !asJSON {
				fmt.Fprintf(c.OutOrStdout(), "restore: %d added, %d updated, %d removed. Run 'keylatch setup vault' and 'keylatch gateway up' if this is a new machine.\n",
					counts[configbackup.ChangeAdd], counts[configbackup.ChangeUpdate], counts[configbackup.ChangeRemove])
			}
			return printRestoreJSON(c, asJSON, res)
		},
	}
	cmd.Flags().Bool("dry-run", false, "show the changes against the current configuration and write nothing")
	cmd.Flags().Bool("json", false, "print the changes as JSON")
	return cmd
}

func countChanges(changes []configbackup.Change) map[string]int {
	out := map[string]int{}
	for _, c := range changes {
		out[c.Kind]++
	}
	return out
}

func printRestoreJSON(c *cobra.Command, asJSON bool, res restoreResult) error {
	if !asJSON {
		return nil
	}
	if res.Changes == nil {
		res.Changes = []configbackup.Change{}
	}
	b, _ := json.MarshalIndent(res, "", "  ")
	fmt.Fprintln(c.OutOrStdout(), string(b))
	return nil
}

// restoreSummary lists each changed file with its diff, the text the human
// approves.
func restoreSummary(changes []configbackup.Change) string {
	var b strings.Builder
	for _, ch := range changes {
		if ch.Kind == configbackup.ChangeSame {
			continue
		}
		fmt.Fprintf(&b, "  %s %s\n", ch.Kind, ch.Name)
		for _, l := range ch.Diff {
			fmt.Fprintf(&b, "      %s\n", l)
		}
	}
	if b.Len() == 0 {
		return "  (no changes)"
	}
	return strings.TrimSuffix(b.String(), "\n")
}

// recordConfigRestore writes the audit event for an approved restore.
func recordConfigRestore(ctx context.Context, ok bool, digest string, counts map[string]int) error {
	outcome := audit.OutcomeOK
	if !ok {
		outcome = audit.OutcomeError
	}
	return recordEventStrict(ctx, audit.Event{
		Action:  audit.ActionConfigRestore,
		Outcome: outcome,
		Extra: map[string]any{
			"files":       counts[configbackup.ChangeAdd] + counts[configbackup.ChangeUpdate] + counts[configbackup.ChangeRemove],
			"change":      fmt.Sprintf("%d added, %d updated, %d removed", counts[configbackup.ChangeAdd], counts[configbackup.ChangeUpdate], counts[configbackup.ChangeRemove]),
			"presence":    digest,
			"caller_kind": callerKindOfProcess(),
		},
	})
}
