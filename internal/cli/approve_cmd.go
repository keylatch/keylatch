// Package cli — approve subcommand (production).
package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/keylatch/keylatch/internal/exitcode"
	"github.com/keylatch/keylatch/internal/gateway/approval"
	"github.com/keylatch/keylatch/internal/llmcontext"
	"github.com/keylatch/keylatch/internal/paths"
	"github.com/keylatch/keylatch/internal/presence"
	"github.com/spf13/cobra"
)

// approveOutput is the JSON shape for `keylatch policy approvals --approve --json`.
// No credential values are present.
type approveOutput struct {
	Token   string `json:"token"`
	Status  string `json:"status"`
	Reason  string `json:"reason,omitempty"`
	Message string `json:"message"`
}

// approveListEntry is the JSON shape for a single entry in `keylatch policy approvals --json`.
type approveListEntry struct {
	Token        string `json:"token"`
	Provider     string `json:"provider"`
	Agent        string `json:"agent"`
	RequestedAt  string `json:"requested_at"`
	TTLRemaining string `json:"ttl_remaining"`
	Status       string `json:"status"`
}

// newApproveCmd returns the `approve` subcommand.
// Registered unconditionally in root.go (not behind experimental gate).
func newApproveCmd() *cobra.Command {
	var reason string
	var useJSON bool

	cmd := &cobra.Command{
		Use:   "approve <token>",
		Short: "Approve a pending secret-access request",
		Long: `Approve a pending secret-access request by token.

The token is the approval ID returned by 'keylatch ui' or by the
Approval Inbox SSE stream. Use 'keylatch policy approvals --approve <token> --reason "why"'
to record a reason for the approval.

Approvals must be performed by a human operator: the command requires an
interactive terminal on stdin, is refused inside a detected LLM session
(see 'keylatch doctor --env' for the recognized signals). With a system broker, the
broker authenticates the displayed request through operating-system presence.
Standalone approvals use the passphrase set with 'keylatch policy approvals'.
Unsigned approvals are never accepted.`,
		Args: cobra.ExactArgs(1),
		RunE: func(c *cobra.Command, args []string) error {
			if err := requireHumanApprover("approve", "KL-4101", "KL-4105"); err != nil {
				return err
			}

			token := args[0]
			if useApprovalBroker() {
				return runBrokerApproval(c, token, "approve", reason, false, false, useJSON)
			}
			approvalsDir := paths.ApprovalsDir(llmcontext.DefaultLookup)
			ar, err := approval.Get(c.Context(), approvalsDir, token)
			if err == nil {
				err = undecided(ar)
			}
			if err != nil {
				return approveError(token, err)
			}
			printApprovalSummary(c.ErrOrStderr(), ar)

			// The human must be present and the approval covers exactly what was
			// shown; a contained run opens an egress path to the bound hosts, so it has its own action.
			action := presence.ActionApprove
			if strings.HasPrefix(ar.Capability, "run:") {
				action = presence.ActionRunApprove
			}
			summary := approvalSummary(ar)
			proof, err := requirePresence(c.Context(), action, "%s", summary)
			if err != nil {
				return err
			}
			if !proof.Covers(action, summary) {
				return NewSecurityBlock("the approval does not cover this request")
			}

			key, err := unlockApprover("approve", "KL-4106", "KL-4107")
			if err != nil {
				return err
			}
			defer clear(key)

			if err := approval.ApproveWithPresence(c.Context(), approvalsDir, token, approval.Digest(ar), reason, approvalPresence(proof), key); err != nil {
				return approveError(token, err)
			}

			out := approveOutput{
				Token:   token,
				Status:  "approved",
				Reason:  reason,
				Message: fmt.Sprintf("approval %q marked as approved", token),
			}

			if useJSON {
				b, _ := json.MarshalIndent(out, "", "  ")
				fmt.Fprintln(c.OutOrStdout(), string(b))
				return nil
			}

			fmt.Fprintf(c.OutOrStdout(), "approved: %s\n", token)
			if reason != "" {
				fmt.Fprintf(c.OutOrStdout(), "reason: %s\n", reason)
			}
			return nil
		},
	}

	cmd.Flags().StringVar(&reason, "reason", "", "reason for the approval (recorded in approval record)")
	cmd.Flags().BoolVar(&useJSON, "json", false, "output result as JSON")

	cmd.AddCommand(newApproveListCmd(), newApproveInitCmd())

	return cmd
}

// newApproveListCmd returns the `approve list` subcommand.
func newApproveListCmd() *cobra.Command {
	var useJSON bool

	cmd := &cobra.Command{
		Use:   "list",
		Short: "List pending approval requests",
		Long: `List all pending approval requests.

Displays token, provider, agent, requested-at timestamp, and TTL remaining.
Requests past their TTL are shown with status "expired" — they will be
swept by the background process and can no longer be acted upon.

Use --json to emit a JSON array for scripting.`,
		RunE: func(c *cobra.Command, _ []string) error {
			requests, err := listApprovalRequests(c.Context())
			if err != nil {
				return fmt.Errorf("approve list: %w", err)
			}

			if len(requests) == 0 {
				if useJSON {
					fmt.Fprintln(c.OutOrStdout(), "[]")
					return nil
				}
				fmt.Fprintln(c.OutOrStdout(), "No pending approvals.")
				return nil
			}

			now := time.Now().UTC()

			if useJSON {
				entries := make([]approveListEntry, 0, len(requests))
				for _, ar := range requests {
					remaining := ar.ExpiresAt.Sub(now)
					ttlStr := formatTTL(remaining)
					entries = append(entries, approveListEntry{
						Token:        ar.Token,
						Provider:     ar.Connection,
						Agent:        ar.Actor,
						RequestedAt:  ar.CreatedAt.UTC().Format(time.RFC3339),
						TTLRemaining: ttlStr,
						Status:       ar.Status,
					})
				}
				b, _ := json.MarshalIndent(entries, "", "  ")
				fmt.Fprintln(c.OutOrStdout(), string(b))
				return nil
			}

			w := tabwriter.NewWriter(c.OutOrStdout(), 0, 4, 2, ' ', 0)
			fmt.Fprintln(w, "ID\tPROVIDER\tAGENT\tREQUESTED-AT\tTTL-REMAINING\tSTATUS")
			for _, ar := range requests {
				remaining := ar.ExpiresAt.Sub(now)
				ttlStr := formatTTL(remaining)
				fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\n",
					ar.Token,
					displaySafe(ar.Connection),
					displaySafe(ar.Actor),
					ar.CreatedAt.UTC().Format(time.RFC3339),
					ttlStr,
					ar.Status,
				)
			}
			return w.Flush()
		},
	}
	cmd.Flags().BoolVar(&useJSON, "json", false, "output as JSON array")
	return cmd
}

// formatTTL formats a duration for TTL display. Negative values show "expired".
func formatTTL(d time.Duration) string {
	if d <= 0 {
		return "expired"
	}
	if d < time.Minute {
		return fmt.Sprintf("%ds", int(d.Seconds()))
	}
	if d < time.Hour {
		return fmt.Sprintf("%dm%ds", int(d.Minutes()), int(d.Seconds())%60)
	}
	return fmt.Sprintf("%dh%dm", int(d.Hours()), int(d.Minutes())%60)
}

// undecided reports why ar can no longer be decided, before the human is
// asked for the approver passphrase.
func undecided(ar *approval.ApprovalRequest) error {
	switch approval.EffectiveStatus(ar, approval.RealClock{}) {
	case approval.StatusPending:
		return nil
	case approval.StatusExpired:
		return &approval.ErrExpiredTTL{ExpiresAt: ar.ExpiresAt}
	default:
		return approval.ErrAlreadyActed
	}
}

// approveError maps approval package errors to CLI errors. Callers return
// it without printing; main prints every *CLIError once.
func approveError(token string, err error) error {
	if errors.Is(err, approval.ErrNotFound) {
		return &CLIError{
			Class:   "Missing",
			Code:    exitcode.Missing,
			Message: fmt.Sprintf("approval %q not found. Check the token with 'keylatch policy approvals'. (KL-4102)", token),
		}
	}
	// ErrExpiredTTL satisfies errors.Is(ErrAlreadyActed) — check it first.
	var expErr *approval.ErrExpiredTTL
	if errors.As(err, &expErr) {
		return &CLIError{
			Class:   "UserError",
			Code:    exitcode.UserError,
			Message: fmt.Sprintf("approval %q %s. The request TTL has elapsed. Ask the agent to re-submit. (KL-4104)", token, expErr.Error()),
		}
	}
	if errors.Is(err, approval.ErrAlreadyActed) {
		return &CLIError{
			Class:   "UserError",
			Code:    exitcode.UserError,
			Message: fmt.Sprintf("approval %q has already been approved or denied. (KL-4103)", token),
		}
	}
	if errors.Is(err, approval.ErrChanged) || errors.Is(err, approval.ErrTTLTooLong) {
		return NewSecurityBlock("approval %q refused: %v. Nothing was signed. (KL-4109)", token, err)
	}
	return &CLIError{
		Class:   "OperationFailed",
		Code:    exitcode.OperationFailed,
		Message: fmt.Sprintf("failed to approve %q: %v. (KL-4100)", token, err),
	}
}
