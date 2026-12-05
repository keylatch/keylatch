// Package cli — backup command.
package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/keylatch/keylatch/internal/audit"
	"github.com/keylatch/keylatch/internal/configbackup"
	"github.com/keylatch/keylatch/internal/llmcontext"
	"github.com/keylatch/keylatch/internal/version"
	"github.com/spf13/cobra"
)

// backupNow is the clock a backup is stamped with. Replaced in tests.
var backupNow = time.Now

// backupResult is what `backup --json` prints.
type backupResult struct {
	Output string                      `json:"output"`
	Files  []configbackup.ManifestFile `json:"files"`
	Counts map[string]int              `json:"counts"`
}

// newBackupCmd returns the `keylatch config backup` subcommand.
//
// backup writes keylatch's own configuration, never a secret value. It is
// blocked in agent sessions because the archive maps references, hosts and
// allowlists, but it reads no value and so needs no presence.
func newBackupCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "backup",
		Short: "Back up keylatch's configuration (never secret values)",
		Long: `backup writes keylatch's own configuration to a tar archive: settings,
policy and grants, custom secret registrations, actors, provider templates and
gateway settings. It holds no secret value: those stay in your vault, and you
recover them from the vault's own export or history.

With the system broker installed the policy in the backup is the broker's signed
policy, read from the broker.

A backup never holds keylatch's key material (keyring, vault identity, gateway
signing key, audit key and salt, proxy CA key), vault access credentials from
'keylatch setup vault', sealed Bitwarden sessions, the audit log or anything
the vault returns. Credential references in config.json are removed.

The archive carries a SHA-256 manifest and is written with mode 0600. It has no
passphrase: it maps your setup (vault references, hostnames, policy), so keep
it private or encrypt it with your own tools. The writer refuses if a secret
scan finds a credential format or a canary in the content.

Put it back with 'keylatch config restore'. See docs/backup.md.`,
		Args: cobra.NoArgs,
		RunE: func(c *cobra.Command, _ []string) error {
			env := llmcontext.DefaultLookup
			if llmcontext.IsLLMSession(env) {
				return NewSecurityBlock("backup is blocked in LLM sessions: the archive maps references, hosts and allowlists; detected via: %s",
					strings.Join(llmcontext.Reasons(env), ", "))
			}
			if err := requireAuditReady("backup"); err != nil {
				return err
			}
			outputPath, _ := c.Flags().GetString("output")
			asJSON, _ := c.Flags().GetBool("json")
			now := backupNow()
			if outputPath == "" {
				outputPath = "keylatch-config-" + now.UTC().Format("2006-01-02T15-04-05Z") + ".tar"
			}

			files, err := configbackup.Collect(configbackup.LayoutFor(env))
			if err != nil {
				return NewUsageError("backup: %v; nothing was written", err)
			}
			if brokerInstalled(env) {
				if files, err = withBrokerPolicy(env, files); err != nil {
					return err
				}
			}
			if err := configbackup.Scan(files, nil); err != nil {
				return NewUsageError("backup: %v. Move the value into your vault and keep only its reference in keylatch", err)
			}
			archive, err := configbackup.Encode(files, version.Version, now)
			if err != nil {
				return NewInternalError("backup: %v", err)
			}
			if err := configbackup.WriteFile(outputPath, archive); err != nil {
				if errors.Is(err, os.ErrExist) {
					return NewUsageError("backup: %s already exists; choose another --output", outputPath)
				}
				return NewUsageError("backup: %v", err)
			}

			res := backupResult{Output: outputPath, Counts: map[string]int{"files": len(files)}}
			for _, f := range files {
				res.Files = append(res.Files, configbackup.ManifestFile{Name: f.Name, Size: int64(len(f.Data))})
				slot, _, _ := strings.Cut(f.Name, "/")
				res.Counts[slot]++
			}
			if err := recordConfigBackup(c.Context(), len(files)); err != nil {
				return unrecordedChange("the backup was written", err)
			}
			if asJSON {
				res.Files = append([]configbackup.ManifestFile{}, res.Files...)
				b, _ := json.MarshalIndent(res, "", "  ")
				fmt.Fprintln(c.OutOrStdout(), string(b))
				return nil
			}
			for _, f := range files {
				fmt.Fprintf(c.OutOrStdout(), "  %s\n", f.Name)
			}
			fmt.Fprintf(c.OutOrStdout(), "backed up %d configuration file(s) to %s (no secret values)\n", len(files), outputPath)
			return nil
		},
	}
	cmd.Flags().String("output", "", "output file path (default: keylatch-config-<timestamp>.tar in cwd); never overwritten")
	cmd.Flags().Bool("json", false, "print the file list and counts as JSON")
	return cmd
}

// recordConfigBackup writes the audit event for a finished backup.
func recordConfigBackup(ctx context.Context, files int) error {
	return recordEventStrict(ctx, audit.Event{
		Action:  audit.ActionConfigBackup,
		Outcome: audit.OutcomeOK,
		Extra: map[string]any{
			"destination_kind": "file",
			"files":            files,
			"caller_kind":      callerKindOfProcess(),
		},
	})
}
