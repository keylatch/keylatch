package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"slices"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/keylatch/keylatch/internal/backend"
	"github.com/keylatch/keylatch/internal/callerkind"
	"github.com/keylatch/keylatch/internal/gateway/token"
	"github.com/keylatch/keylatch/internal/llmcontext"
	"github.com/keylatch/keylatch/internal/paths"
	"github.com/keylatch/keylatch/internal/presence"
	"github.com/spf13/cobra"
)

// savedTokenPath is the backend entry `gateway token create --save` stores an
// actor's token at: one entry per actor, replaced by each save.
func savedTokenPath(actor string) string {
	return "default/gateway/" + actor + "/token"
}

// tokenBackend is the backend `--save` writes to and revoke cleans up; a var
// so tests can substitute one.
var tokenBackend = func(c *cobra.Command, env llmcontext.Lookup) tokenStore {
	return newDispatchedStore(loadCLIConfig(c), env)
}

type tokenStore interface {
	Set(ctx context.Context, path string, value []byte, meta backend.Meta) error
	Delete(ctx context.Context, path string) error
}

func newGatewayTokenCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "token",
		Short: "Manage gateway tokens",
		Long: `Gateway tokens are signed, scoped session tokens. A token carries an actor name and the
capabilities given with --allow, nothing else; the gateway checks it on every request.

  keylatch gateway token create devbox-mint --allow github.mint --out ~/.config/devbox/mint-token
  keylatch gateway token list
  keylatch gateway token revoke devbox-mint`,
	}
	cmd.AddCommand(newGatewayTokenCreateCmd())
	cmd.AddCommand(newGatewayTokenListCmd())
	cmd.AddCommand(newGatewayTokenRevokeCmd())
	return cmd
}

func newGatewayTokenCreateCmd() *cobra.Command {
	var (
		allow    []string
		ttlStr   string
		maxUses  int
		outPath  string
		save     bool
		renewFor string
	)
	cmd := &cobra.Command{
		Use:   "create ACTOR",
		Short: "Mint a new gateway token",
		Long: `Mint a gateway token for ACTOR with the capabilities given by --allow (none by default).

Where the token goes:
  (default)   printed on stdout with its id, accessor and expiry
  --quiet     only the token, on one line, for a pipe or $(...)
  --out FILE  written to FILE alone (atomically, mode 0600; a missing parent directory is
              created 0700; a symlink or non-regular FILE is refused); stdout shows only
              the id, accessor and expiry
  --save      also stored in the configured backend at default/gateway/ACTOR/token, replacing
              that actor's previous saved token; revoke removes it again

--renewable-for DURATION lets the token live on while it is used: use moves its expiry
forward, never past DURATION from now, and the actor and capabilities stay the same.

With --out or --save the token is not printed. Any capability needs your approval.`,
		Example: `  keylatch gateway token create devbox-mint --allow github.mint --out ~/.config/devbox/mint-token
  keylatch gateway token create ci --allow github.mint --ttl 30m --quiet
  keylatch gateway token create devbox --allow github.proxy --save
  keylatch gateway token create devbox-mint --allow github.mint --ttl 1h --renewable-for 720h --out ~/.config/devbox/mint-token`,
		Args: cobra.ExactArgs(1),
		RunE: func(c *cobra.Command, args []string) error {
			env := llmcontext.DefaultLookup
			actor := args[0]
			if err := token.CheckActor(actor); err != nil {
				return NewUsageError("gateway token create: %v", err)
			}
			quiet, _ := c.Flags().GetBool("quiet")

			// Refuse MaxUses=0 inside LLM session (unlimited tokens not allowed from LLM).
			isLLM := llmcontext.IsLLMSession(env)
			if isLLM && maxUses == 0 {
				return fmt.Errorf("gateway token create: MaxUses=0 (unlimited) tokens are not allowed in LLM sessions")
			}

			ttl := token.DefaultTTL
			if ttlStr != "" {
				var err error
				ttl, err = time.ParseDuration(ttlStr)
				if err != nil {
					return fmt.Errorf("gateway token create: invalid --ttl: %w", err)
				}
			}
			// A longer lifetime used to be shortened to the maximum without a
			// word, so a token meant to last a month died after an hour.
			if ttl <= 0 || ttl > token.MaxTTL {
				return NewUsageError("gateway token create: --ttl %s: a token lives from 1s to %s", ttl, token.MaxTTL)
			}
			var renewUntil time.Time
			if renewFor != "" {
				d, err := time.ParseDuration(renewFor)
				if err != nil || d <= 0 || d > token.MaxRenewWindow {
					return NewUsageError("gateway token create: --renewable-for %q must be a duration up to %s, for example 720h", renewFor, token.MaxRenewWindow)
				}
				if maxUses > 0 {
					return NewUsageError("gateway token create: --renewable-for cannot be combined with --max-uses: renewing would reset the use count")
				}
				renewUntil = time.Now().Add(d)
			}
			if save && !connectionNameRE.MatchString(actor) {
				return NewUsageError("gateway token create: --save needs an actor name of letters, digits, '.', '_' and '-'")
			}
			if save && isLLM {
				return NewSecurityBlock("gateway token create: --save is refused in an LLM session; run it from your own shell")
			}

			// A token without capabilities reaches nothing; any capability
			// widens what its holder can do, so a human approves it.
			if len(allow) > 0 {
				summary := fmt.Sprintf("Allow gateway token for %q: %s, ttl %s, max uses %d", actor, strings.Join(allow, ", "), ttl, maxUses)
				if !renewUntil.IsZero() {
					summary += fmt.Sprintf(", kept alive by use for up to %s (it ends after %s unused)", renewFor, ttl)
				}
				if _, err := requirePresence(c.Context(), presence.ActionGatewayToken, "%s", summary); err != nil {
					return err
				}
			}

			signingKey, err := LoadGatewaySigningKey(env, false)
			if err != nil {
				return fmt.Errorf("gateway token create: read signing key: %w", err)
			}
			defer clear(signingKey)

			storePath := paths.GatewayTokens(env)
			spec := token.TokenSpec{
				Actor:        actor,
				Capabilities: allow,
				TTL:          ttl,
				MaxUses:      maxUses,
				LLMSession:   isLLM,
				Caller:       callerkind.Local(env, interactiveStdin()).Kind,
				StorePath:    storePath,
				SigningKey:   signingKey,
				RenewUntil:   renewUntil,
			}
			if save {
				spec.SavedTo = savedTokenPath(actor)
			}

			jwt, t, err := token.Mint(spec)
			if err != nil {
				return fmt.Errorf("gateway token create: %w", err)
			}
			// A token that did not reach every place asked for is revoked, so
			// no half-delivered token stays valid.
			undo := func(cause error) error {
				if rerr := token.Revoke(t.ID, storePath, signingKey); rerr != nil {
					return fmt.Errorf("%w (and revoking the new token failed: %v; run `keylatch gateway token revoke %s`)", cause, rerr, t.ID)
				}
				return fmt.Errorf("%w; the new token was revoked", cause)
			}
			if save {
				if err := tokenBackend(c, env).Set(c.Context(), spec.SavedTo, []byte(jwt), backend.Meta{}); err != nil {
					return undo(fmt.Errorf("gateway token create: save to the backend: %w", err))
				}
			}
			if outPath != "" {
				if err := writeSecretFile(outPath, []byte(jwt)); err != nil {
					return undo(fmt.Errorf("gateway token create: --out: %w", err))
				}
			}

			w := c.OutOrStdout()
			if outPath == "" && !save {
				if quiet {
					fmt.Fprintln(w, jwt)
					return nil
				}
				fmt.Fprintf(w, "token: %s\n", jwt)
			} else if quiet {
				return nil
			}
			if outPath != "" {
				fmt.Fprintf(w, "written: %s\n", outPath)
			}
			if save {
				fmt.Fprintf(w, "saved: %s\n", spec.SavedTo)
			}
			fmt.Fprintf(w, "id: %s\n", t.ID)
			fmt.Fprintf(w, "accessor: %s\n", t.Accessor)
			fmt.Fprintf(w, "expires: %s\n", t.ExpiresAt.Format(time.RFC3339))
			if t.RenewUntil != nil {
				fmt.Fprintf(w, "renew_until: %s\n", t.RenewUntil.Format(time.RFC3339))
			}
			return nil
		},
	}
	cmd.Flags().StringArrayVar(&allow, "allow", nil, "capability to allow, repeatable (e.g. github.mint, openrouter.chat)")
	cmd.Flags().StringVar(&ttlStr, "ttl", "10m", "token lifetime, 1s to 1h (e.g. 10m, 1h)")
	cmd.Flags().IntVar(&maxUses, "max-uses", 0, "maximum uses (0=unlimited)")
	cmd.Flags().StringVar(&outPath, "out", "", "write the token alone to this file (atomic, mode 0600) instead of printing it")
	cmd.Flags().BoolVar(&save, "save", false, "also store the token in the configured backend at default/gateway/ACTOR/token")
	cmd.Flags().StringVar(&renewFor, "renewable-for", "", "let the token live on while it is used, for at most this long from now (up to 8760h); the actor and capabilities stay the same")
	return cmd
}

func newGatewayTokenListCmd() *cobra.Command {
	var useJSON bool
	cmd := &cobra.Command{
		Use:   "list",
		Short: "List active gateway tokens (no token values)",
		RunE: func(c *cobra.Command, _ []string) error {
			env := llmcontext.DefaultLookup
			storePath := paths.GatewayTokens(env)

			toks, err := token.List(token.ListOpts{}, storePath)
			if err != nil {
				return fmt.Errorf("gateway token list: %w", err)
			}

			if useJSON {
				b, _ := json.Marshal(toks)
				fmt.Fprintln(c.OutOrStdout(), string(b))
				return nil
			}

			return printTokenTable(c.OutOrStdout(), toks)
		},
	}
	cmd.Flags().BoolVar(&useJSON, "json", false, "output as JSON")
	return cmd
}

// printTokenTable prints tokens with their accessor shortened to the prefix
// revoke accepts.
func printTokenTable(out io.Writer, toks []token.Token) error {
	tw := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "ACCESSOR\tACTOR\tCAPABILITIES\tEXPIRES\tLLM")
	for _, t := range toks {
		caps := "n/a"
		if len(t.Capabilities) > 0 {
			caps = strings.Join(t.Capabilities, ",")
		}
		llmStr := "no"
		if t.LLMSession {
			llmStr = "yes"
		}
		acc := t.Accessor
		if len(acc) > token.MinAccessorPrefix {
			acc = acc[:token.MinAccessorPrefix] + "..."
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n", acc, t.Actor, caps, t.ExpiresAt.Format(time.RFC3339), llmStr)
	}
	return tw.Flush()
}

func newGatewayTokenRevokeCmd() *cobra.Command {
	var all, keepNewest bool
	cmd := &cobra.Command{
		Use:   "revoke ID|ACCESSOR|ACTOR",
		Short: "Revoke gateway tokens by id, accessor (or its listed prefix) or actor",
		Long: `Revoke a gateway token, and the tokens derived from it, by its id, its accessor, the
accessor prefix 'gateway token list' prints (8 or more characters), or its actor name.

When an actor has several active tokens they are listed and nothing is revoked unless
--all (revoke every one) or --keep-newest (revoke all but the most recent) is given.
A token stored with 'create --save' also loses its backend entry, unless a newer saved
token of the same actor replaced it.`,
		Example: `  keylatch gateway token revoke devbox-mint
  keylatch gateway token revoke devbox-mint --keep-newest
  keylatch gateway token revoke 3f9c2a1b`,
		Args: cobra.ExactArgs(1),
		RunE: func(c *cobra.Command, args []string) error {
			if all && keepNewest {
				return NewUsageError("gateway token revoke: --all and --keep-newest cannot be combined")
			}
			env := llmcontext.DefaultLookup
			storePath := paths.GatewayTokens(env)
			signingKey, err := LoadGatewaySigningKey(env, false)
			if err != nil {
				return fmt.Errorf("gateway token revoke: read signing key: %w", err)
			}
			defer clear(signingKey)
			matches, err := token.Find(args[0], storePath)
			if err != nil {
				return fmt.Errorf("gateway token revoke: %q: %w", args[0], err)
			}
			targets := matches
			if len(matches) > 1 {
				switch {
				case all:
				case keepNewest:
					targets = matches[1:] // Find returns the newest first
				default:
					fmt.Fprintf(c.ErrOrStderr(), "%d active tokens match %q:\n", len(matches), args[0])
					_ = printTokenTable(c.ErrOrStderr(), matches)
					return NewUsageError("gateway token revoke: %q matches %d tokens; pass --all to revoke them all, --keep-newest to keep the most recent, or an accessor to pick one", args[0], len(matches))
				}
			}
			for _, t := range targets {
				if err := token.Revoke(t.ID, storePath, signingKey); err != nil {
					return fmt.Errorf("gateway token revoke: %s: %w", t.ID, err)
				}
				fmt.Fprintf(c.OutOrStdout(), "gateway: token %s revoked (actor %s)\n", t.ID, t.Actor)
			}
			removeSavedTokens(c, env, storePath, targets)
			return nil
		},
	}
	cmd.Flags().BoolVar(&all, "all", false, "revoke every active token that matches")
	cmd.Flags().BoolVar(&keepNewest, "keep-newest", false, "revoke every matching token but the most recently issued")
	return cmd
}

// removeSavedTokens deletes the backend entry of each revoked token that holds
// it: the entry holds the newest token saved there, so it stays when a newer
// saved token is still active. A failure is reported, not fatal: the tokens
// are already revoked and the entry is useless.
func removeSavedTokens(c *cobra.Command, env llmcontext.Lookup, storePath string, revoked []token.Token) {
	saved := map[string]bool{}
	for _, t := range revoked {
		if t.SavedTo != "" {
			saved[t.SavedTo] = true
		}
	}
	if len(saved) == 0 {
		return
	}
	all, _ := token.List(token.ListOpts{IncludeExpired: true, IncludeRevoked: true}, storePath)
	for _, p := range slices.Sorted(maps.Keys(saved)) {
		var newest *token.Token
		for i := range all {
			if all[i].SavedTo == p && (newest == nil || all[i].IssuedAt.After(newest.IssuedAt)) {
				newest = &all[i]
			}
		}
		if newest != nil && !newest.Revoked {
			continue
		}
		err := tokenBackend(c, env).Delete(c.Context(), p)
		switch {
		case err == nil:
			fmt.Fprintf(c.OutOrStdout(), "gateway: removed the saved token at %s\n", p)
		case errors.Is(err, backend.ErrNotFound):
		default:
			fmt.Fprintf(c.ErrOrStderr(), "gateway: the token is revoked, but removing its saved copy at %s failed: %v\n", p, err)
		}
	}
}
