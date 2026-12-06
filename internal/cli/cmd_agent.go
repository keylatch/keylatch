package cli

import (
	"fmt"
	"strings"

	"github.com/keylatch/keylatch/internal/agent"
	"github.com/keylatch/keylatch/internal/agentsnippet"
	"github.com/keylatch/keylatch/internal/exitcode"
	"github.com/keylatch/keylatch/internal/llmcontext"
	"github.com/spf13/cobra"
)

// newAgentSetupCmd returns the `agent setup` command.
func newAgentSetupCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "setup <agent>",
		Short: "Install keylatch integration for an AI agent that is not a coding-agent harness",
		Args:  cobra.ExactArgs(1),
		RunE: func(c *cobra.Command, args []string) error {
			ctx := c.Context()
			cfg := loadCLIConfig(c)
			store := newDispatchedStore(cfg, llmcontext.DefaultLookup)

			modeStr, _ := c.Flags().GetString("mode")
			dryRun, _ := c.Flags().GetBool("dry-run")
			force, _ := c.Flags().GetBool("force")
			diff, _ := c.Flags().GetBool("diff")
			namespace, _ := c.Flags().GetString("namespace")

			mode := agentsnippet.ProfileMode(modeStr)
			if mode == "" {
				mode = agentsnippet.ProfileModeMCP
			}

			// Gate --force on !IsLLMSession().
			if force && llmcontext.IsLLMSession(llmcontext.DefaultLookup) {
				fmt.Fprintln(c.ErrOrStderr(), "[keylatch] Error: --force is not permitted inside an LLM session")
				return reported(exitcode.SecurityBlock, nil)
			}

			preset, err := agent.Get(args[0])
			if err != nil {
				// Actionable error for unknown/undetected agents.
				fmt.Fprintf(c.ErrOrStderr(), "Error: agent %q not found.\n\n  %v\n\n", args[0], err)
				fmt.Fprintf(c.ErrOrStderr(), "  Coding agents (keylatch setup agent): %s\n", strings.Join(installableIDs(), ", "))
				fmt.Fprintln(c.ErrOrStderr(), "  Other agents (keylatch setup agent): openhands, openclaw, nanoclaw, hermes, n8n, dify, custom")
				return reported(exitcode.UserError, err)
			}

			opts := agent.SetupOptions{
				Mode:      mode,
				DryRun:    dryRun,
				Force:     force,
				Namespace: namespace,
			}

			if diff {
				d, err := preset.Diff(ctx, opts, store)
				if err != nil {
					fmt.Fprintf(c.ErrOrStderr(), "Error: %v\n", err)
					return reported(exitcode.OperationFailed, err)
				}
				if d.Content != "" {
					fmt.Fprintln(c.OutOrStdout(), d.Content)
				} else {
					fmt.Fprintln(c.OutOrStdout(), "No changes.")
				}
				return nil
			}

			receipt, err := preset.Setup(ctx, opts, store)
			if err != nil {
				fmt.Fprintf(c.ErrOrStderr(), "Error: %v\n", err)
				return reported(exitcode.OperationFailed, err)
			}

			for _, f := range receipt.FilesWritten {
				fmt.Fprintf(c.OutOrStdout(), "Written: %s\n", f)
			}
			if receipt.Instructions != "" {
				fmt.Fprintln(c.OutOrStdout(), "\n"+receipt.Instructions)
			}
			return nil
		},
	}
	cmd.Flags().String("mode", "mcp", "profile mode: mcp|run|gateway")
	cmd.Flags().Bool("dry-run", false, "show what would be changed without writing files")
	cmd.Flags().Bool("force", false, "overwrite existing config (blocked inside LLM sessions)")
	cmd.Flags().Bool("diff", false, "show diff against current config")
	cmd.Flags().String("namespace", "default", "vault namespace")
	return cmd
}
