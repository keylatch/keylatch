package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"

	"github.com/keylatch/keylatch/internal/gateway/approval"
	"github.com/keylatch/keylatch/internal/grant"
	"github.com/keylatch/keylatch/internal/llmcontext"
	"github.com/keylatch/keylatch/internal/paths"
	"github.com/spf13/cobra"
)

// delegateTo is delegate with the target's output sent to w. delegate hands
// the target the caller's output, so the caller writes to w for the call.
func delegateTo(from, to *cobra.Command, args []string, w io.Writer) error {
	prev := from.OutOrStdout()
	from.SetOut(w)
	defer from.SetOut(prev)
	return delegate(from, to, args)
}

// newPolicyTreeCmd returns `policy`: who may use which connection, and the
// requests waiting for a decision.
func newPolicyTreeCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "policy",
		Short: "Decide who may use which connection",
		Long: `Policy decides which callers may use which connections, and how: rules, short
lived grants and the access requests waiting for a decision. The default policy
(created by 'keylatch setup') lets only a human use a connection.`,
		Example: `  keylatch policy list
  keylatch policy allow npm --as host
  keylatch policy check agent openai`,
	}
	cmd.AddCommand(newPolicyListTreeCmd(), newPolicyAllowTreeCmd(), newPolicyDenyTreeCmd(),
		newPolicyCheckCmd(), newPolicyExplainCmd(), newPolicyApprovalsCmd())
	return cmd
}

func newPolicyListTreeCmd() *cobra.Command {
	rules, grants := newPolicyListCmd(), newGrantListCmd()
	cmd := &cobra.Command{
		Use:   "list",
		Short: "List policy rules and grants",
		Long: `List the policy rules, then the grants (short-lived allowances made with
'policy allow --ttl'). With --json the output is one object with "rules" and
"grants". Expired and revoked grants are hidden unless asked for.`,
		Example: `  keylatch policy list
  keylatch policy list --json --include-expired`,
		Args: cobra.NoArgs,
	}
	allFlagsFrom(cmd, rules)
	allFlagsFrom(cmd, grants)
	cmd.RunE = func(c *cobra.Command, _ []string) error {
		asJSON, _ := c.Flags().GetBool("json")
		if !asJSON {
			if err := delegate(c, rules, nil); err != nil {
				return err
			}
			fmt.Fprintln(c.OutOrStdout())
			return delegate(c, grants, nil)
		}
		var r, g bytes.Buffer
		if err := delegateTo(c, rules, nil, &r); err != nil {
			return err
		}
		if err := delegateTo(c, grants, nil, &g); err != nil {
			return err
		}
		return json.NewEncoder(c.OutOrStdout()).Encode(map[string]json.RawMessage{
			"rules":  json.RawMessage(bytes.TrimSpace(orNull(r.Bytes()))),
			"grants": json.RawMessage(bytes.TrimSpace(orNull(g.Bytes()))),
		})
	}
	return cmd
}

func orNull(b []byte) []byte {
	if len(bytes.TrimSpace(b)) == 0 {
		return []byte("null")
	}
	return b
}

func newPolicyAllowTreeCmd() *cobra.Command {
	allow, create := newPolicyAllowCmd(), newGrantCreateCmd()
	cmd := &cobra.Command{
		Use:   "allow <connection> --as <kind> | <actor> <connection>",
		Short: "Allow a caller kind or an actor to use a connection",
		Long: allow.Long + `

--ttl makes the allowance short-lived. With --max-requests the allowance is a
grant that ends after that many uses (and at the end of --ttl, when given); a grant
takes --capability, --command and --cwd, but not --approval, --runtime or --note.`,
		Example: `  keylatch policy allow npm --as host
  keylatch policy allow ci-bot openai --ttl 1h
  keylatch policy allow ci-bot openai --ttl 15m --max-requests 5`,
		Args: allow.Args,
	}
	allFlagsFrom(cmd, allow)
	cmd.Flags().Int("max-requests", 0, "end the allowance after this many uses (a grant)")
	cmd.RunE = func(c *cobra.Command, args []string) error {
		if !c.Flags().Changed("max-requests") {
			return delegate(c, allow, args)
		}
		if len(args) != 2 {
			return NewUsageError("--max-requests makes a grant for one actor: keylatch policy allow <actor> <connection> --max-requests N")
		}
		for _, name := range []string{"as", "approval", "runtime", "note"} {
			if c.Flags().Changed(name) {
				return NewUsageError("--max-requests makes a grant, which has no --%s; drop --%s, or drop --max-requests to add a rule", name, name)
			}
		}
		if err := create.Flags().Set("actor", args[0]); err != nil {
			return err
		}
		n, _ := c.Flags().GetInt("max-requests")
		if err := create.Flags().Set("max-uses", fmt.Sprint(n)); err != nil {
			return err
		}
		return delegate(c, create, []string{args[1]})
	}
	return cmd
}

func newPolicyDenyTreeCmd() *cobra.Command {
	byKind, remove, revokeGrant, revokeToken := newPolicyDenyCmd(), newPolicyRemoveCmd(), newGrantRevokeCmd(), newBrokerRevokeCmd()
	cmd := &cobra.Command{
		Use:   "deny <connection> --as <kind> | <id>",
		Short: "Deny a caller kind, or remove a rule, a grant or an active token",
		Long: `Deny a caller kind the use of a connection (--as agent|host|service|human), or
remove what <id> names: a grant, a policy rule or an active scoped token.
With --all, revoke every active token, or the tokens of one --actor; you are
asked to confirm unless --yes is given. Needs a human at a terminal.`,
		Example: `  keylatch policy deny npm --as host
  keylatch policy deny 3f1c2e8a-7d1e-4a52-9a0c-0d2b1d8f6a11
  keylatch policy deny --all --actor ci-bot --yes`,
		Args: cobra.MaximumNArgs(1),
	}
	allFlagsFrom(cmd, byKind)
	allFlagsFrom(cmd, revokeToken)
	cmd.RunE = func(c *cobra.Command, args []string) error {
		switch {
		case c.Flags().Changed("as"):
			return delegate(c, byKind, args)
		case c.Flags().Changed("all") || c.Flags().Changed("actor"):
			return delegate(c, revokeToken, args)
		case len(args) == 0:
			return NewUsageError("name a connection with --as, or an id to remove")
		}
		id := args[0]
		if grants, err := grant.List(context.Background(), paths.Grants(llmcontext.DefaultLookup), grant.ListOpts{IncludeExpired: true, IncludeRevoked: true}); err == nil {
			for _, g := range grants {
				if g.ID == id {
					return delegate(c, revokeGrant, args)
				}
			}
		}
		if p, err := loadOrDefaultPolicy(paths.Policy(llmcontext.DefaultLookup)); err == nil {
			for _, r := range p.Rules {
				if r.ID == id {
					return delegate(c, remove, args)
				}
			}
		}
		return delegate(c, revokeToken, args)
	}
	return cmd
}

// newPolicyExplainCmd explains why a connection is, or a command would be, allowed or denied.
func newPolicyExplainCmd() *cobra.Command {
	pol, run := newExplainPolicyCmd(), newExplainRunCmd()
	cmd := &cobra.Command{
		Use:   "explain [<connection>] [-- <command> [args...]]",
		Short: "Explain what policy decides for a connection or a command",
		Long: `Explain what policy decides for a connection, or, with a command after --, how
a run of that command would be treated: which rule applies, which runtime mode
is chosen and why. It changes nothing and reads no value.`,
		Example: `  keylatch policy explain openai
  keylatch policy explain openai -- python script.py`,
		Args: cobra.ArbitraryArgs,
	}
	allFlagsFrom(cmd, pol)
	allFlagsFrom(cmd, run)
	cmd.RunE = func(c *cobra.Command, args []string) error {
		if c.ArgsLenAtDash() >= 0 {
			if c.ArgsLenAtDash() != 1 {
				return NewUsageError("usage: keylatch policy explain <connection> -- <command> [args...]")
			}
			return delegate(c, run, args)
		}
		return delegate(c, pol, args)
	}
	return cmd
}

// newPolicyApprovalsCmd lists the pending access requests and decides them.
func newPolicyApprovalsCmd() *cobra.Command {
	list, approve, deny, initKey := newApproveListCmd(), newApproveCmd(), newDenyCmd(), newApproveInitCmd()
	cmd := &cobra.Command{
		Use:   "approvals [--approve <id> | --deny <id>]",
		Short: "List pending access requests and approve or deny them",
		Long: `List the access requests waiting for a decision, or decide one with --approve
or --deny. Deciding needs a human at a terminal and the approver passphrase; the
first time, you are asked to choose one. --deny --all denies every pending
request (asking first unless --yes).`,
		Example: `  keylatch policy approvals
  keylatch policy approvals --approve 7c1f --reason "weekly report"
  keylatch policy approvals --deny 7c1f`,
		Args: cobra.NoArgs,
	}
	allFlagsFrom(cmd, list)
	flagsFrom(cmd, approve, "reason")
	flagsFrom(cmd, deny, "all", "yes")
	cmd.Flags().String("approve", "", "approve the request with this id")
	cmd.Flags().String("deny", "", "deny the request with this id")
	cmd.RunE = func(c *cobra.Command, _ []string) error {
		approveID, _ := c.Flags().GetString("approve")
		denyID, _ := c.Flags().GetString("deny")
		all, _ := c.Flags().GetBool("all")
		switch {
		case approveID != "" && (denyID != "" || all):
			return NewUsageError("--approve cannot be combined with --deny")
		case approveID != "":
			if _, err := approval.LoadApproverKey(approverKeyPath(llmcontext.DefaultLookup)); err != nil && interactiveStdin() {
				if err := delegate(c, initKey, nil); err != nil {
					return err
				}
			}
			return delegate(c, approve, []string{approveID})
		case denyID != "":
			return delegate(c, deny, []string{denyID})
		case all:
			return delegate(c, deny, nil)
		}
		return delegate(c, list, nil)
	}
	return cmd
}
