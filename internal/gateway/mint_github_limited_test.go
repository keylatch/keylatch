package gateway

import (
	"net/http"
	"strings"
	"testing"
	"time"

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

// A terminal answer alone does not let a person's token mint under the
// default callers; the platform's confirmation does.
func TestMintGitHub_LimitedHumanTokenNeedsAPlatformApproval(t *testing.T) {
	h := newMintHarness(t, testMintPolicy, true)
	for _, approval := range []string{"tty", ""} {
		if w := h.post(h.limitedVia(callerkind.Human, approval, "octo/app"), `{"repository":"octo/app"}`); w.Code != http.StatusForbidden {
			t.Errorf("approval %q: got %d", approval, w.Code)
		}
	}
	if w := h.post(h.limitedVia(callerkind.Human, "tty+touchid", "octo/app"), `{"repository":"octo/app"}`); w.Code != http.StatusOK {
		t.Errorf("platform approval: got %d", w.Code)
	}
	// The owner may name humans, and then a terminal answer is enough.
	named := &config.GitHubAppMintPolicy{AllowRepos: []string{"octo/app"}, Callers: []string{"service", "human"}}
	h = newMintHarness(t, named, true)
	if w := h.post(h.limitedVia(callerkind.Human, "tty", "octo/app"), `{"repository":"octo/app"}`); w.Code != http.StatusOK {
		t.Errorf("callers list with human: got %d", w.Code)
	}
	// The defaults spelled out are the owner's choice: no exception.
	spelled := &config.GitHubAppMintPolicy{AllowRepos: []string{"octo/app"}, Callers: []string{"service", "host"}}
	h = newMintHarness(t, spelled, true)
	if w := h.post(h.limitedVia(callerkind.Human, "tty+polkit", "octo/app"), `{"repository":"octo/app"}`); w.Code != http.StatusForbidden {
		t.Errorf("spelled-out defaults: got %d", w.Code)
	}
}

func TestMintGitHub_LimitedTokenIsCappedToPushAndPullRequests(t *testing.T) {
	wide := &config.GitHubAppMintPolicy{
		AllowRepos:        []string{"octo/app"},
		PermissionCeiling: map[string]string{"contents": "admin", "pull_requests": "write", "metadata": "read", "issues": "write", "workflows": "write"},
	}
	h := newMintHarness(t, wide, true)
	j := h.limitedAs(callerkind.Human, "octo/app")
	for _, body := range []string{
		`{"repository":"octo/app","permissions":{"issues":"write"}}`,
		`{"repository":"octo/app","permissions":{"workflows":"write"}}`,
		`{"repository":"octo/app","permissions":{"contents":"admin"}}`,
	} {
		if w := h.post(j, body); w.Code != http.StatusForbidden {
			t.Errorf("%s: got %d", body, w.Code)
		}
	}
	if len(h.gh.posts) != 0 {
		t.Fatal("GitHub was asked for a token")
	}

	// With no permissions named, the cap cut by a stricter policy is used.
	strict := &config.GitHubAppMintPolicy{
		AllowRepos:        []string{"octo/app"},
		PermissionCeiling: map[string]string{"contents": "read", "pull_requests": "write", "metadata": "read"},
	}
	h = newMintHarness(t, strict, true)
	if w := h.post(h.limitedAs(callerkind.Human, "octo/app"), `{"repository":"octo/app"}`); w.Code != http.StatusOK {
		t.Fatalf("got %d %s", w.Code, w.Body.String())
	}
	perms := h.gh.posts[0]["permissions"].(map[string]any)
	if perms["contents"] != "read" || perms["pull_requests"] != "write" || perms["metadata"] != "read" || len(perms) != 3 {
		t.Fatalf("permissions = %v", perms)
	}
}

// A VM's token is limited to repositories too, but it is for a proxy listener:
// the mint route refuses it, whatever repository it asks for.
func TestMintGitHub_RefusesAVMToken(t *testing.T) {
	h := newMintHarness(t, testMintPolicy, true)
	j, _, err := token.Mint(token.TokenSpec{Actor: "vm-devbox", Capabilities: []string{token.ProxyRepositoryCapability}, Repositories: []string{"octo/app"},
		TTL: time.Hour, SigningKey: h.signing, StorePath: h.storePath, Caller: callerkind.Human, Approval: "tty+polkit"})
	if err != nil {
		t.Fatal(err)
	}
	w := h.post(j, `{"repository":"octo/app"}`)
	if w.Code != http.StatusForbidden {
		t.Fatalf("got %d %s", w.Code, w.Body.String())
	}
	if len(h.gh.posts) != 0 {
		t.Fatal("GitHub was asked for a token")
	}
}
