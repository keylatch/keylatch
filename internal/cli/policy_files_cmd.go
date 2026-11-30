package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/keylatch/keylatch/examples"
	"github.com/keylatch/keylatch/internal/audit"
	"github.com/keylatch/keylatch/internal/callerkind"
	"github.com/keylatch/keylatch/internal/llmcontext"
	"github.com/keylatch/keylatch/internal/paths"
	"github.com/keylatch/keylatch/internal/policy"
	"github.com/keylatch/keylatch/internal/policy/connpolicy"
	"github.com/keylatch/keylatch/internal/policy/enforce"
	"github.com/keylatch/keylatch/internal/policy/hostimport"
	"github.com/keylatch/keylatch/internal/presence"
	"github.com/spf13/cobra"
)

// exampleDocuments parses the embedded example documents with the given file
// names, or all of them when none are given.
func exampleDocuments(names ...string) (map[string]connpolicy.Document, error) {
	entries, err := examples.PolicyD.ReadDir("policy.d")
	if err != nil {
		return nil, err
	}
	out := map[string]connpolicy.Document{}
	for _, e := range entries {
		if len(names) > 0 && !slices.Contains(names, e.Name()) {
			continue
		}
		data, err := examples.PolicyD.ReadFile("policy.d/" + e.Name())
		if err != nil {
			return nil, err
		}
		d, err := connpolicy.Parse(data)
		if err != nil {
			return nil, fmt.Errorf("example %s: %w", e.Name(), err)
		}
		out[d.Connection] = d
	}
	return out, nil
}

// writeExamples copies the embedded example documents into dir under their
// own file names.
func writeExamples(dir string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	entries, err := examples.PolicyD.ReadDir("policy.d")
	if err != nil {
		return err
	}
	for _, e := range entries {
		data, err := examples.PolicyD.ReadFile("policy.d/" + e.Name())
		if err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(dir, e.Name()), data, 0o600); err != nil {
			return err
		}
	}
	return nil
}

type policyCheckOptions struct {
	as, runtime, action, actor string
	json                       bool
}

type policyCheckResult struct {
	Connection       string `json:"connection"`
	Caller           string `json:"caller"`
	Runtime          string `json:"runtime,omitempty"`
	Action           string `json:"action"`
	Allow            bool   `json:"allow"`
	Reason           string `json:"reason,omitempty"`
	SafeFix          string `json:"safe_fix,omitempty"`
	Source           string `json:"source"`
	RuleID           string `json:"rule_id,omitempty"`
	GrantID          string `json:"grant_id,omitempty"`
	ApprovalRequired bool   `json:"approval_required,omitempty"`
	MaxTTLSeconds    int    `json:"max_ttl_seconds,omitempty"`
}

// parseCallerKind accepts the four kinds a policy can name.
func parseCallerKind(s string) (callerkind.Kind, error) {
	k := callerkind.Kind(s)
	if !slices.Contains(connpolicy.Kinds, k) {
		return "", NewUsageError("--as %q is not a caller kind; use agent, host, service or human", s)
	}
	return k, nil
}

// runPolicyCheckAs answers what enforce.Decide would answer for a caller of
// the given kind. It reads policy and changes nothing.
func runPolicyCheckAs(c *cobra.Command, args []string, o policyCheckOptions) error {
	kind, err := parseCallerKind(o.as)
	if err != nil {
		return err
	}
	if o.runtime != "" {
		if err := policy.ValidateRuntimeMode(o.runtime); err != nil {
			return NewUsageError("--runtime: %v", err)
		}
	}
	var command []string
	if dash := c.ArgsLenAtDash(); dash >= 0 {
		command = args[dash:]
	}
	d := enforce.Decide(c.Context(), enforce.Request{
		Connection: args[0],
		Action:     o.action,
		Runtime:    o.runtime,
		Caller:     kind,
		Actor:      o.actor,
		Command:    command,
	})
	res := policyCheckResult{
		Connection: args[0], Caller: string(kind), Runtime: o.runtime, Action: o.action,
		Allow: d.Allow, Reason: d.Reason, SafeFix: d.SafeFix, Source: d.Source, RuleID: d.RuleID, GrantID: d.GrantID,
		ApprovalRequired: d.ApprovalRequired, MaxTTLSeconds: int(d.MaxTTL.Seconds()),
	}
	if o.json {
		b, _ := json.MarshalIndent(res, "", "  ")
		fmt.Fprintln(c.OutOrStdout(), string(b))
	} else if d.Allow {
		fmt.Fprintf(c.OutOrStdout(), "ALLOW (%s)", d.Source)
		if d.ApprovalRequired {
			fmt.Fprint(c.OutOrStdout(), " [approval required]")
		}
		fmt.Fprintln(c.OutOrStdout())
	} else {
		fmt.Fprintf(c.OutOrStdout(), "DENY: %s\n", d.Reason)
		if d.SafeFix != "" {
			fmt.Fprintf(c.OutOrStdout(), "  fix: %s\n", d.SafeFix)
		}
	}
	if !d.Allow {
		return NewPolicyDeny("policy check: %s", d.Reason)
	}
	return nil
}

func newPolicyImportCmd() *cobra.Command {
	var (
		from        string
		settings    []string
		connections []string
		dryRun      bool
	)
	cmd := &cobra.Command{
		Use:   "import <dir|file.yaml> | --from claude-code|codex|gemini",
		Short: "Replace the connection policy from documents, or bound it by an agent's sandbox",
		Long: `With a directory, validate every *.json file in it against the connection policy
schema, show what would change, and replace the connection policy with them. With
a YAML file, compile the one-file form (defaults, connections, commands) into one
document per connection. Nothing changes if any file is invalid. The replacement
needs a human at a terminal: the summary shown there is the diff.

With --from, read the sandbox settings of an agent harness (--settings names the
files; the harness's own are used otherwise) and record its limits in the policy:
the domains it allows, the paths it can write and the paths it denies. The import
only narrows: egress becomes the intersection of the policy's list and the
harness's, writes must stay inside the harness's writable paths, and its denies are
added. It fails when the harness runs keylatch, or a program that can start it,
outside its sandbox.`,
		Args: cobra.MaximumNArgs(1),
		RunE: func(c *cobra.Command, args []string) error {
			if from != "" {
				if len(args) > 0 {
					return NewUsageError("policy import: --from takes no path")
				}
				if brokerInstalled(llmcontext.DefaultLookup) {
					return NewUsageError("policy import: --from edits the policy files of this user, and the system broker keeps the policy; bound a policy directory and import that")
				}
				return runPolicyImportHost(c, from, settings, connections, dryRun)
			}
			if len(args) != 1 {
				return NewUsageError("policy import: name a directory or a YAML file, or use --from")
			}
			return runPolicyImportFiles(c, args[0], dryRun)
		},
	}
	cmd.Flags().StringVar(&from, "from", "", "read the sandbox limits of claude-code, codex or gemini")
	cmd.Flags().StringArrayVar(&settings, "settings", nil, "settings file to read with --from (repeatable)")
	cmd.Flags().StringArrayVar(&connections, "connection", nil, "connection to bound with --from (repeatable; default every connection)")
	cmd.Flags().BoolVar(&dryRun, "dry-run", false, "show the changes and stop")
	return cmd
}

func runPolicyImportFiles(c *cobra.Command, source string, dryRun bool) error {
	info, err := os.Stat(source)
	if err != nil {
		return NewUsageError("policy import: %v", err)
	}
	brokered := brokerInstalled(llmcontext.DefaultLookup)
	if brokered && info.IsDir() {
		return brokerPolicyImport(c, llmcontext.DefaultLookup, source)
	}
	var incoming map[string]connpolicy.Document
	if info.IsDir() {
		incoming, err = connpolicy.ReadDir(source, false)
		if err == nil && len(incoming) == 0 {
			return NewUsageError("policy import: no *.json files in %q", source)
		}
	} else {
		var data []byte
		if data, err = os.ReadFile(source); err == nil { //nolint:gosec // G304: the caller names the policy file to import
			incoming, err = connpolicy.ParseYAML(data)
		}
	}
	if err != nil {
		return NewUsageError("policy import: %v; nothing was changed", err)
	}
	if brokered {
		return brokerPolicyImportDocs(c, llmcontext.DefaultLookup, incoming)
	}
	return applyPolicyImport(c, incoming, fmt.Sprintf("from %s", source), dryRun)
}

// applyPolicyImport shows the diff against the stored policy, asks a human to
// approve it and replaces the policy.
func applyPolicyImport(c *cobra.Command, incoming map[string]connpolicy.Document, what string, dryRun bool) error {
	store := connpolicy.Store{Dir: paths.PolicyDir(llmcontext.DefaultLookup)}
	current, err := store.LoadAll()
	if err != nil {
		fmt.Fprintf(c.ErrOrStderr(), "policy import: the existing policy is unreadable and will be replaced: %v\n", err)
		current = map[string]connpolicy.Document{}
	}
	lines := connpolicy.Diff(current, incoming)
	if len(lines) == 0 {
		fmt.Fprintln(c.OutOrStdout(), "policy import: no changes")
		return nil
	}
	diff := "  " + strings.Join(lines, "\n  ")
	fmt.Fprintf(c.OutOrStdout(), "Changes:\n%s\n", diff)
	if dryRun {
		return nil
	}

	proof, err := requirePolicyChange(c.Context(), presence.ActionPolicyChange, "import", "",
		"Import %d connection policy document(s) %s:\n%s", len(incoming), what, diff)
	if err != nil {
		return err
	}
	if err := store.Replace(incoming); err != nil {
		return fmt.Errorf("policy import: %w", err)
	}
	recordPolicyChange(c.Context(), audit.OutcomeOK, "import", "", proof.Digest, "")
	fmt.Fprintf(c.OutOrStdout(), "policy import: %d document(s) imported\n", len(incoming))
	return nil
}

func runPolicyImportHost(c *cobra.Command, host string, settings, only []string, dryRun bool) error {
	home, _ := os.UserHomeDir()
	dir, _ := os.Getwd()
	files := settings
	if len(files) == 0 {
		files = hostimport.DefaultFiles(host, home, dir)
	}
	bounds, err := hostimport.Load(host, files)
	if err != nil {
		return NewUsageError("policy import: %v", err)
	}
	if bad := hostimport.LintExcluded(bounds.Excluded); len(bad) > 0 {
		return NewPolicyDeny("policy import: host.sandbox.keylatch_excluded: %s runs these commands outside its sandbox, which lets an agent reach Keylatch without the daemon's checks: %s. Remove them from the settings and import again",
			host, strings.Join(bad, "; "))
	}
	for _, w := range bounds.Warnings {
		fmt.Fprintf(c.ErrOrStderr(), "policy import: %s\n", w)
	}
	store := connpolicy.Store{Dir: paths.PolicyDir(llmcontext.DefaultLookup)}
	current, err := store.LoadAll()
	if err != nil {
		return fmt.Errorf("policy import: %w", err)
	}
	if len(current) == 0 {
		return NewUsageError("policy import: there is no connection policy to bound; run `keylatch policy init`")
	}
	for _, name := range only {
		if _, ok := current[name]; !ok {
			return NewUsageError("policy import: no connection policy for %q", name)
		}
	}
	bounded := make(map[string]connpolicy.Document, len(current))
	for name, doc := range current {
		if len(only) == 0 || slices.Contains(only, name) {
			doc = doc.WithHost(bounds.HostBounds)
		}
		bounded[name] = doc
	}
	return applyPolicyImport(c, bounded, fmt.Sprintf("bounded by the %s sandbox settings (%s)", host, strings.Join(bounds.Files, ", ")), dryRun)
}

func newPolicyExportCmd() *cobra.Command {
	var force bool
	cmd := &cobra.Command{
		Use:   "export <dir>",
		Short: "Write the connection policy documents to a directory",
		Args:  cobra.ExactArgs(1),
		RunE: func(c *cobra.Command, args []string) error {
			dir := args[0]
			if brokerInstalled(llmcontext.DefaultLookup) {
				return brokerPolicyExport(c, llmcontext.DefaultLookup, dir, force)
			}
			docs, err := (connpolicy.Store{Dir: paths.PolicyDir(llmcontext.DefaultLookup)}).LoadAll()
			if err != nil {
				return fmt.Errorf("policy export: %w", err)
			}
			if len(docs) == 0 {
				return NewUsageError("policy export: there is no connection policy; run `keylatch policy init`")
			}
			if err := os.MkdirAll(dir, 0o700); err != nil {
				return fmt.Errorf("policy export: %w", err)
			}
			for _, conn := range connpolicy.Connections(docs) {
				path := filepath.Join(dir, connpolicy.FileName(conn))
				if _, err := os.Stat(path); err == nil && !force {
					return NewUsageError("policy export: %s exists; use --force to overwrite", path)
				} else if err != nil && !errors.Is(err, fs.ErrNotExist) {
					return fmt.Errorf("policy export: %w", err)
				}
				b, err := connpolicy.Marshal(docs[conn])
				if err != nil {
					return err
				}
				if err := os.WriteFile(path, b, 0o600); err != nil {
					return fmt.Errorf("policy export: %w", err)
				}
			}
			fmt.Fprintf(c.OutOrStdout(), "policy export: %d document(s) written to %s\n", len(docs), dir)
			return nil
		},
	}
	cmd.Flags().BoolVar(&force, "force", false, "overwrite files that exist")
	return cmd
}

func newPolicyDenyCmd() *cobra.Command {
	var as string
	cmd := &cobra.Command{
		Use:   "deny <connection> --as agent|host|service|human",
		Short: "Deny a caller kind the use of a connection",
		Long: `Set callers.<kind> of the connection's policy document to deny, creating the
document if the connection has none. Needs a human at a terminal; with the
system broker installed the change goes to the broker's signed policy.`,
		Example: "  keylatch policy deny npm --as host",
		Args:    cobra.ExactArgs(1),
		RunE: func(c *cobra.Command, args []string) error {
			kind, err := parseCallerKind(as)
			if err != nil {
				return err
			}
			return setCallerRule(c, "deny", args[0], kind,
				func(connpolicy.CallerRule) (connpolicy.CallerRule, []string) { return connpolicy.CallerRule{}, nil },
				fmt.Sprintf("Deny %s callers the use of %q", kind, args[0]),
				fmt.Sprintf("%s callers are denied the use of %s", kind, args[0]))
		},
	}
	cmd.Flags().StringVar(&as, "as", "", "caller kind to deny: agent, host, service or human (required)")
	_ = cmd.MarkFlagRequired("as")
	return cmd
}

// setCallerRule sets callers.<kind> of the connection's policy document,
// creating the document if the connection has none, after a human approves.
// build receives the entry now in the document and returns the new one, with
// notes on what it kept. With the system broker installed the change is made to
// the broker's signed policy, against the policy it was read from; otherwise it
// edits this user's policy directory.
func setCallerRule(c *cobra.Command, change, connection string, kind callerkind.Kind, build func(connpolicy.CallerRule) (connpolicy.CallerRule, []string), prompt, done string) error {
	var notes []string
	edit := func(docs map[string]connpolicy.Document) (connpolicy.Document, error) {
		doc, ok := docs[connection]
		if !ok {
			doc = connpolicy.Document{SchemaVersion: connpolicy.SchemaVersion, Connection: connection, Default: "deny"}
		}
		if doc.Callers == nil {
			doc.Callers = map[callerkind.Kind]connpolicy.CallerRule{}
		}
		doc.Callers[kind], notes = build(doc.Callers[kind])
		if err := doc.Validate(); err != nil {
			return doc, NewUsageError("policy %s: %v", change, err)
		}
		return doc, nil
	}
	finish := func() {
		fmt.Fprintln(c.OutOrStdout(), done)
		if len(notes) > 0 {
			fmt.Fprintf(c.OutOrStdout(), "kept from the existing %s entry: %s\n", kind, strings.Join(notes, ", "))
		}
	}
	lookup := llmcontext.DefaultLookup
	if brokerInstalled(lookup) {
		if err := brokerSetDocument(c, lookup, change, connection, edit); err != nil {
			return err
		}
		finish()
		return nil
	}
	proof, err := requirePolicyChange(c.Context(), presence.ActionPolicyChange, change, connection, "%s", prompt)
	if err != nil {
		return err
	}
	store := connpolicy.Store{Dir: paths.PolicyDir(lookup)}
	docs, err := store.LoadAll()
	if err != nil {
		return fmt.Errorf("policy %s: %w", change, err)
	}
	doc, err := edit(docs)
	if err != nil {
		return err
	}
	docs[connection] = doc
	if err := store.Replace(docs); err != nil {
		return fmt.Errorf("policy %s: %w", change, err)
	}
	recordPolicyChange(c.Context(), audit.OutcomeOK, change, connection, proof.Digest, "")
	finish()
	return nil
}

// allowedRule returns the entry that allows a caller kind after an allow with
// the given flags. Everything the flags do not set stays as it is in the
// existing entry: executables, units, approval, request cap, and any ttl or
// runtimes not named. Tiers are added to the ones the kind already had, which
// are its defaults when the entry named none. The notes list what was kept.
func allowedRule(kind callerkind.Kind, tiers, runtimes []string, ttl string) func(connpolicy.CallerRule) (connpolicy.CallerRule, []string) {
	return func(old connpolicy.CallerRule) (connpolicy.CallerRule, []string) {
		rule := old
		rule.Allow = true
		var notes []string
		if len(tiers) > 0 {
			have := old.Tiers
			if old.Allow && len(have) == 0 {
				have = connpolicy.DefaultTiers(kind)
			}
			rule.Tiers = nil
			for _, t := range connpolicy.AllTiers {
				if slices.Contains(have, t) || slices.Contains(tiers, t) {
					rule.Tiers = append(rule.Tiers, t)
				}
			}
		}
		if len(runtimes) > 0 {
			rule.Runtimes = slices.Clone(old.Runtimes)
			for _, r := range runtimes {
				if !slices.Contains(rule.Runtimes, r) {
					rule.Runtimes = append(rule.Runtimes, r)
				}
			}
		}
		if ttl != "" {
			rule.TTL = ttl
		}
		// What an entry kept is listed whether it was allowed before or denied: a
		// denied entry that flips to allow takes its executables, units and
		// limits live, and the person approving should see them.
		if len(old.Exe) > 0 {
			notes = append(notes, fmt.Sprintf("%d executable pattern(s)", len(old.Exe)))
		}
		if len(old.Units) > 0 {
			notes = append(notes, fmt.Sprintf("%d unit(s)", len(old.Units)))
		}
		if old.Approval != "" {
			notes = append(notes, "approval "+old.Approval)
		}
		if old.MaxRequests > 0 {
			notes = append(notes, fmt.Sprintf("max_requests %d", old.MaxRequests))
		}
		if ttl == "" && old.TTL != "" {
			notes = append(notes, "ttl "+old.TTL)
		}
		if len(runtimes) == 0 && len(old.Runtimes) > 0 {
			notes = append(notes, "runtimes "+strings.Join(old.Runtimes, ","))
		}
		if len(tiers) == 0 && len(old.Tiers) > 0 {
			notes = append(notes, "tiers "+strings.Join(old.Tiers, ","))
		}
		return rule, notes
	}
}
