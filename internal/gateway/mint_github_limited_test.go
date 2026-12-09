package gateway

import (
	"net/http"
	"strings"
	"testing"

	"github.com/keylatch/keylatch/internal/callerkind"
	"github.com/keylatch/keylatch/internal/config"
	"github.com/keylatch/keylatch/internal/gateway/token"
)

// A token a person limited to one repository mints for it with the default
// caller rule, which refuses a person's token otherwise.
func TestMintGitHub_LimitedHumanTokenMintsForItsRepository(t *testing.T) {
	h := newMintHarness(t, testMintPolicy, true)

	if w := h.post(h.mintAs(callerkind.Human, false), `{"repository":"octo/app"}`); w.Code != http.StatusForbidden {
		t.Fatalf("an unlimited human token must stay refused by the default policy, got %d", w.Code)
	}
	w := h.post(h.limitedAs(callerkind.Human, "octo/app"), `{"repository":"octo/app"}`)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), fakeInstallationToken) {
		t.Fatalf("got %d %s", w.Code, w.Body.String())
	}
}

// Another repository is refused even when the policy allows it.
func TestMintGitHub_LimitedTokenRefusesAnotherRepository(t *testing.T) {
	policy := &config.GitHubAppMintPolicy{AllowRepos: []string{"octo/app", "octo/tools"}}
	for _, kind := range []callerkind.Kind{callerkind.Human, callerkind.Host, callerkind.Service} {
		h := newMintHarness(t, policy, true)
		w := h.post(h.limitedAs(kind, "octo/app"), `{"repository":"octo/tools"}`)
		if w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), "mint_denied") {
			t.Errorf("%s: got %d %s", kind, w.Code, w.Body.String())
		}
		if len(h.gh.posts) != 0 {
			t.Errorf("%s: GitHub was asked for a token", kind)
		}
	}
}

func TestMintGitHub_LimitedTokenStillMeetsThePolicy(t *testing.T) {
	cases := map[string]*config.GitHubAppMintPolicy{
		"repository not listed": {AllowRepos: []string{"octo/other"}},
		"owner denied":          {AllowRepos: []string{"octo/app"}, DenyOwners: []string{"octo"}},
		"callers list excludes": {AllowRepos: []string{"octo/app"}, Callers: []string{"service"}},
		"no policy":             nil,
	}
	for name, policy := range cases {
		h := newMintHarness(t, policy, true)
		if w := h.post(h.limitedAs(callerkind.Human, "octo/app"), `{"repository":"octo/app"}`); w.Code != http.StatusForbidden {
			t.Errorf("%s: got %d %s", name, w.Code, w.Body.String())
		}
	}
	h := newMintHarness(t, testMintPolicy, true)
	if w := h.post(h.limitedAs(callerkind.Human, "octo/app"), `{"repository":"octo/app","permissions":{"contents":"admin"}}`); w.Code != http.StatusForbidden {
		t.Errorf("above the ceiling: got %d", w.Code)
	}
}

func TestMintGitHub_LimitedTokenOfAnAgentNeverMints(t *testing.T) {
	h := newMintHarness(t, testMintPolicy, true)
	if w := h.post(h.limitedAs(callerkind.Agent, "octo/app"), `{"repository":"octo/app"}`); w.Code != http.StatusForbidden {
		t.Fatalf("got %d %s", w.Code, w.Body.String())
	}
}

// A limited token has no capability for any other route, so the proxy and the
// provider routes never accept it.
func TestLimitedTokenIsRefusedWhereTheLimitIsNotApplied(t *testing.T) {
	h := newMintHarness(t, testMintPolicy, true)
	j := h.limitedAs(callerkind.Human, "octo/app")
	tok, err := token.Verify(j, nil, h.signing, h.storePath)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []string{MintGitHubCapability, ProxyGitHubCapability, "openrouter.chat_completion"} {
		if token.HasCapability(tok, c) {
			t.Errorf("limited token has %q", c)
		}
	}
}

// Revoking the token ends it at once.
func TestMintGitHub_RevokedLimitedTokenIsRefused(t *testing.T) {
	h := newMintHarness(t, testMintPolicy, true)
	j := h.limitedAs(callerkind.Human, "octo/app")
	recs, err := token.List(token.ListOpts{}, h.storePath)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range recs {
		if r.Actor == "sbx-box" {
			if err := token.Revoke(r.ID, h.storePath, h.signing); err != nil {
				t.Fatal(err)
			}
		}
	}
	if w := h.post(j, `{"repository":"octo/app"}`); w.Code != http.StatusUnauthorized {
		t.Fatalf("a revoked limited token: got %d", w.Code)
	}
}
