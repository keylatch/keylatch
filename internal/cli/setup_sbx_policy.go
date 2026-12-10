package cli

import (
	"context"
	"fmt"
	"io"
	"maps"
	"slices"
	"strings"

	"github.com/keylatch/keylatch/internal/config"
	"github.com/keylatch/keylatch/internal/onboarding"
	"github.com/keylatch/keylatch/internal/policy/mint"
)

// maxListed is how many repositories are shown at once; with more, the person
// types part of a name first.
const maxListed = 10

// maxChoiceTries is how many wrong answers end the question.
const maxChoiceTries = 10

// chooseRepository shows the repositories, or asks for part of a name when
// there are many, and asks again after an answer that matches none.
func (s *sbxSetup) chooseRepository(ctx context.Context, a onboarding.Asker, repos []string) (string, error) {
	shown := repos
	for range maxChoiceTries {
		prompt := "Choose: "
		if len(shown) <= maxListed {
			for i, r := range shown {
				fmt.Fprintf(s.out, "  %d) %s\n", i+1, r)
			}
		} else {
			prompt = fmt.Sprintf("%d repositories. Type part of the name: ", len(shown))
		}
		answer, err := a.Ask(ctx, prompt, nil)
		if err != nil {
			return "", err
		}
		if answer == "" {
			continue
		}
		if len(shown) <= maxListed {
			if n := parseNumber(answer); n >= 1 && n <= len(shown) {
				return shown[n-1], nil
			}
		}
		if i := slices.IndexFunc(repos, func(r string) bool { return strings.EqualFold(r, answer) }); i >= 0 {
			return repos[i], nil
		}
		found := matching(repos, answer)
		switch {
		case len(found) == 0:
			fmt.Fprintf(s.out, "No repository matches %q.\n", terminalSafe(answer))
			shown = repos
		case len(found) > maxListed:
			fmt.Fprintf(s.out, "%d repositories match. Type more of the name.\n", len(found))
			shown = found
		default:
			shown = found
		}
	}
	return "", onboarding.ErrSbxChoiceInvalid
}

func parseNumber(s string) int {
	n := 0
	for _, r := range s {
		if r < '0' || r > '9' || n > 1<<20 {
			return 0
		}
		n = n*10 + int(r-'0')
	}
	return n
}

func matching(repos []string, part string) []string {
	part = strings.ToLower(part)
	var out []string
	for _, r := range repos {
		if strings.Contains(strings.ToLower(r), part) {
			out = append(out, r)
		}
	}
	return out
}

// canMint reports whether the gateway's policy, as it is or as setup will
// create it, accepts a pass approved the given way. No policy yet means setup
// writes one that lists no callers.
func (s *sbxSetup) canMint(platformApproved bool) bool {
	p := s.policy()
	if p == nil {
		return platformApproved
	}
	return mint.AcceptsApprovedHuman(p, platformApproved)
}

// ensureAllowed makes the gateway's policy list repo, asking for approval of
// that one change, and tells the person when the policy would still refuse.
func (s *sbxSetup) ensureAllowed(ctx context.Context, repo string) error {
	if err := s.allow(ctx, repo); err != nil {
		return err
	}
	p := s.policy()
	if p == nil {
		return onboarding.ErrSbxPolicy
	}
	req := mint.Request{Repository: repo, Permissions: mint.LimitedPermissions(p)}
	if err := mint.CheckGitHubAppApproved(p, mint.CallerHuman, req, []string{repo}, s.platform()); err != nil {
		return onboarding.ErrSbxPolicy.With(err)
	}
	return nil
}

// callersChange says exactly what to add so a terminal approval is accepted.
func (s *sbxSetup) callersChange() string {
	connection := githubConnection
	callers := []string{"service", "host"}
	if cfg, err := operatorConfig(); err == nil {
		if c := settingsFromConfig(cfg).GitHubMint; c != "" {
			connection = c
		}
		if p := githubAppMintPolicy(cfg, connection); p != nil && len(p.Callers) > 0 {
			callers = p.Callers
		}
	}
	if !slices.Contains(callers, "human") {
		callers = append(slices.Clone(callers), "human")
	}
	return fmt.Sprintf("To allow it, change the gateway like this:\n"+
		"  1. keylatch gateway status --json > gateway.json   (keep the \"config\" part of the file)\n"+
		"  2. in gateway.json set connections.%s.mint_policy.callers to [%s]\n"+
		"  3. keylatch gateway apply -f gateway.json\n", connection, quoteList(callers))
}

func quoteList(l []string) string {
	q := make([]string, len(l))
	for i, v := range l {
		q[i] = `"` + v + `"`
	}
	return strings.Join(q, ", ")
}

// allowRepoInPolicy adds repo to the repositories the gateway's GitHub mint
// policy allows, turning the GitHub mint connection on and creating the policy
// when there is none. It shows the one change and asks for the approval
// `gateway apply` asks for; nothing is written without it.
func allowRepoInPolicy(ctx context.Context, w io.Writer, repo string) error {
	cfg, path, err := operatorConfigForEdit()
	if err != nil {
		return onboarding.ErrConfigUnreadable.With(err)
	}
	st := settingsFromConfig(cfg)
	if st.GitHubMint == "" {
		st.GitHubMint = githubConnection
	}
	next := cfg
	next.Connections = maps.Clone(cfg.Connections)
	if next.Connections == nil {
		next.Connections = map[string]config.ConnectionPolicy{}
	}
	if cfg.Gateway != nil {
		g := *cfg.Gateway
		next.Gateway = &g
	}
	if err := storeGatewaySettings(&next, st); err != nil {
		return onboarding.ErrConfigUnreadable.With(err)
	}
	cp := next.Connections[st.GitHubMint]
	mp := config.MintPolicy{}
	if cp.Mint != nil {
		mp = *cp.Mint
	}
	pol := config.GitHubAppMintPolicy{}
	if mp.GitHubApp != nil {
		pol = *mp.GitHubApp
	}
	owner, _, _ := strings.Cut(repo, "/")
	listed := slices.ContainsFunc(pol.AllowRepos, func(r string) bool { return strings.EqualFold(r, repo) }) ||
		slices.ContainsFunc(pol.AllowOwners, func(o string) bool { return strings.EqualFold(o, owner) })
	if !listed {
		pol.AllowRepos = append(slices.Clone(pol.AllowRepos), repo)
	}
	if err := mint.Validate(&pol); err != nil {
		return onboarding.ErrSbxPolicy.With(err)
	}
	mp.GitHubApp = &pol
	cp.Mint = &mp
	next.Connections[st.GitHubMint] = cp

	diff := settingsDiff(managedLines(cfg), managedLines(next))
	if len(diff) == 0 {
		return nil
	}
	fmt.Fprintf(w, "\nThe gateway does not allow %s yet. Keylatch will change it:\n", repo)
	for _, l := range diff {
		fmt.Fprintf(w, "  %s\n", terminalSafe(l))
	}
	fields := changedSettings(diff)
	if err := authorizeGatewayApply(ctx, "setup sbx", diff, fields); err != nil {
		return onboarding.ErrSbxNotApproved.With(err)
	}
	class, err := writeGatewayApply(w, path, cfg, next, len(diff), false)
	if rerr := recordGatewayApplyResult(ctx, fields, class, err); rerr != nil && err == nil {
		return unrecordedChange("the gateway settings were changed", rerr)
	}
	if err != nil {
		return onboarding.ErrSbxPolicy.With(err)
	}
	return nil
}
