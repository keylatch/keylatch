package mint_test

import (
	"testing"
	"time"

	"github.com/keylatch/keylatch/internal/config"
	"github.com/keylatch/keylatch/internal/policy/mint"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func basePolicy() *config.GitHubAppMintPolicy {
	return &config.GitHubAppMintPolicy{
		DenyOwners:        []string{"abugodev"},
		AllowOwners:       []string{"example-org"},
		AllowRepos:        []string{"keylatch/keylatch", "abugodev/site"},
		PermissionCeiling: map[string]string{"contents": "write", "pull_requests": "write", "metadata": "read"},
		MaxTTL:            3600,
	}
}

func req(repo string, perms map[string]string) mint.Request {
	return mint.Request{Repository: repo, Permissions: perms}
}

var contentsWrite = map[string]string{"contents": "write", "metadata": "read"}

func TestMintDenyOwnerWinsOverAllowRepos(t *testing.T) {
	err := mint.CheckGitHubApp(basePolicy(), mint.CallerService, req("abugodev/site", contentsWrite))
	require.ErrorIs(t, err, mint.ErrDenied)
	assert.Contains(t, err.Error(), "deny list")

	err = mint.CheckGitHubApp(basePolicy(), mint.CallerService, req("AbugoDev/site", contentsWrite))
	require.ErrorIs(t, err, mint.ErrDenied, "owner matching ignores case")
}

func TestMintAllowlistAndCeiling(t *testing.T) {
	p := basePolicy()
	assert.NoError(t, mint.CheckGitHubApp(p, mint.CallerService, req("example-org/any", contentsWrite)))
	assert.NoError(t, mint.CheckGitHubApp(p, mint.CallerHost, req("keylatch/keylatch", map[string]string{"contents": "read"})))

	err := mint.CheckGitHubApp(p, mint.CallerService, req("keylatch/other", contentsWrite))
	assert.ErrorIs(t, err, mint.ErrDenied, "repo neither owner-allowed nor listed")

	err = mint.CheckGitHubApp(p, mint.CallerService, req("example-org/any", map[string]string{"workflows": "write"}))
	assert.ErrorIs(t, err, mint.ErrDenied, "permission absent from the ceiling")

	err = mint.CheckGitHubApp(p, mint.CallerService, req("example-org/any", map[string]string{"metadata": "write"}))
	assert.ErrorIs(t, err, mint.ErrDenied, "level above the ceiling")

	err = mint.CheckGitHubApp(p, mint.CallerService, req("example-org/any", map[string]string{"contents": "admin"}))
	assert.ErrorIs(t, err, mint.ErrDenied)

	err = mint.CheckGitHubApp(p, mint.CallerService, req("example-org/any", nil))
	assert.ErrorIs(t, err, mint.ErrDenied, "empty permission set")
}

func TestMintEmptyAllowlistsDenyEverything(t *testing.T) {
	p := basePolicy()
	p.AllowOwners, p.AllowRepos = nil, nil
	assert.ErrorIs(t, mint.CheckGitHubApp(p, mint.CallerService, req("example-org/any", contentsWrite)), mint.ErrDenied)

}

func TestMintDefaultCeilingWhenUnset(t *testing.T) {
	p := basePolicy()
	p.PermissionCeiling = nil
	assert.Equal(t, map[string]string{"contents": "write", "pull_requests": "write", "metadata": "read"}, mint.EffectiveCeiling(p))
	assert.NoError(t, mint.CheckGitHubApp(p, mint.CallerService, req("example-org/any", map[string]string{"contents": "write", "pull_requests": "write", "metadata": "read"})))
	for _, perms := range []map[string]string{
		{"contents": "admin"}, {"metadata": "write"}, {"workflows": "write"}, {"actions": "read"},
		{"administration": "read"}, {"organization_administration": "read"},
	} {
		assert.ErrorIs(t, mint.CheckGitHubApp(p, mint.CallerService, req("example-org/any", perms)), mint.ErrDenied, "%v", perms)
	}
	// An explicit ceiling replaces the default; it does not add to it.
	p.PermissionCeiling = map[string]string{"contents": "read"}
	assert.ErrorIs(t, mint.CheckGitHubApp(p, mint.CallerService, req("example-org/any", map[string]string{"pull_requests": "write"})), mint.ErrDenied)
	assert.Equal(t, []string{"service", "host"}, mint.EffectiveCallers(p))
}

func TestMintNilPolicyDenies(t *testing.T) {
	assert.ErrorIs(t, mint.CheckGitHubApp(nil, mint.CallerService, req("example-org/any", contentsWrite)), mint.ErrDenied)
}

func TestMintAgentDeniedByDefault(t *testing.T) {
	p := basePolicy()
	assert.ErrorIs(t, mint.CheckGitHubApp(p, mint.CallerAgent, req("example-org/any", contentsWrite)), mint.ErrDenied)
	assert.ErrorIs(t, mint.CheckGitHubApp(nil, mint.CallerAgent, req("example-org/any", contentsWrite)), mint.ErrDenied)

	p.Callers = []string{"agent"}
	assert.ErrorIs(t, mint.CheckGitHubApp(p, mint.CallerAgent, req("example-org/any", contentsWrite)), mint.ErrDenied)
	assert.ErrorIs(t, mint.Validate(p), mint.ErrInvalidPolicy)
}

func TestMintCallerKinds(t *testing.T) {
	p := basePolicy()
	assert.NoError(t, mint.CheckGitHubApp(p, mint.CallerService, req("example-org/a", contentsWrite)))
	assert.NoError(t, mint.CheckGitHubApp(p, mint.CallerHost, req("example-org/a", contentsWrite)))
	assert.ErrorIs(t, mint.CheckGitHubApp(p, mint.CallerHuman, req("example-org/a", contentsWrite)), mint.ErrDenied,
		"humans are not in the default caller set")

	p.Callers = []string{"service"}
	assert.ErrorIs(t, mint.CheckGitHubApp(p, mint.CallerHost, req("example-org/a", contentsWrite)), mint.ErrDenied)

	p.Callers = []string{"human"}
	assert.NoError(t, mint.CheckGitHubApp(p, mint.CallerHuman, req("example-org/a", contentsWrite)))

	p.Callers = []string{"robot"}
	assert.ErrorIs(t, mint.CheckGitHubApp(p, mint.CallerService, req("example-org/a", contentsWrite)), mint.ErrInvalidPolicy)
}

func TestMintMaxTTLValidated(t *testing.T) {
	for _, ttl := range []int{-1, 3601, 86400} {
		p := basePolicy()
		p.MaxTTL = ttl
		assert.ErrorIs(t, mint.Validate(p), mint.ErrInvalidPolicy, "max_ttl %d", ttl)
		assert.ErrorIs(t, mint.CheckGitHubApp(p, mint.CallerService, req("example-org/a", contentsWrite)), mint.ErrInvalidPolicy)
	}
	p := basePolicy()
	p.MaxTTL = 0
	assert.Equal(t, time.Hour, mint.MaxLifetime(p))
	p.MaxTTL = 1800
	assert.NoError(t, mint.Validate(p))
	assert.Equal(t, 30*time.Minute, mint.MaxLifetime(p))
}

func TestMintInvalidCeilingOrRepoInPolicy(t *testing.T) {
	p := basePolicy()
	p.PermissionCeiling["contents"] = "owner"
	assert.ErrorIs(t, mint.Validate(p), mint.ErrInvalidPolicy)

	p = basePolicy()
	p.AllowRepos = []string{"no-slash"}
	assert.ErrorIs(t, mint.Validate(p), mint.ErrInvalidPolicy)
}

func TestParseRepository(t *testing.T) {
	o, n, err := mint.ParseRepository("example-org/keylatch.go")
	require.NoError(t, err)
	assert.Equal(t, "example-org", o)
	assert.Equal(t, "keylatch.go", n)
	for _, bad := range []string{"", "a", "a/", "/b", "a/b/c", "a/..", "-a/b", "a b/c", "a/b?x"} {
		_, _, err := mint.ParseRepository(bad)
		assert.Error(t, err, bad)
	}
}

func TestParsePermission(t *testing.T) {
	k, v, err := mint.ParsePermission("pull_requests=write")
	require.NoError(t, err)
	assert.Equal(t, "pull_requests", k)
	assert.Equal(t, "write", v)
	for _, bad := range []string{"contents", "contents=", "=read", "Contents=read", "contents=owner", "a-b=read"} {
		_, _, err := mint.ParsePermission(bad)
		assert.Error(t, err, bad)
	}
}

func TestCheckGitHubAppPlaceholderAdmitsListedCallersOnly(t *testing.T) {
	p := &config.GitHubAppMintPolicy{
		PlaceholderCallers: []string{"agent"},
		AllowOwners:        []string{"octo"},
		PermissionCeiling:  map[string]string{"contents": "write"},
	}
	req := mint.Request{Repository: "octo/app", Permissions: map[string]string{"contents": "write"}}
	require.NoError(t, mint.CheckGitHubAppPlaceholder(p, mint.CallerAgent, req))
	assert.ErrorIs(t, mint.CheckGitHubAppPlaceholder(p, mint.CallerHost, req), mint.ErrDenied)
	assert.ErrorIs(t, mint.CheckGitHubApp(p, mint.CallerAgent, req), mint.ErrDenied, "an agent still cannot mint a token for itself")
	over := mint.Request{Repository: "octo/app", Permissions: map[string]string{"contents": "admin"}}
	assert.ErrorIs(t, mint.CheckGitHubAppPlaceholder(p, mint.CallerAgent, over), mint.ErrDenied)
	assert.ErrorIs(t, mint.CheckGitHubAppPlaceholder(nil, mint.CallerAgent, req), mint.ErrDenied)
	p.PlaceholderCallers = []string{"robot"}
	assert.ErrorIs(t, mint.CheckGitHubAppPlaceholder(p, mint.CallerAgent, req), mint.ErrInvalidPolicy)
}

func TestApprovedHumanMintsForItsOneRepositoryUnderTheDefaultCallers(t *testing.T) {
	p := basePolicy() // no callers list: the default admits service and host only
	one := []string{"keylatch/keylatch"}

	require.Error(t, mint.CheckGitHubApp(p, mint.CallerHuman, req("keylatch/keylatch", contentsWrite)), "without the approval a human is refused")
	require.NoError(t, mint.CheckGitHubAppApproved(p, mint.CallerHuman, req("keylatch/keylatch", contentsWrite), one, true))
}

func TestApprovedHumanGetsNothingBeyondTheCallerRule(t *testing.T) {
	one := []string{"keylatch/keylatch"}
	r := func(repo string) mint.Request { return req(repo, contentsWrite) }

	// Another repository, though the policy allows it.
	assert.ErrorIs(t, mint.CheckGitHubAppApproved(basePolicy(), mint.CallerHuman, r("abugodev/site"), one, true), mint.ErrDenied)
	// A repository the policy does not list.
	p := basePolicy()
	p.AllowRepos = []string{"abugodev/site"}
	assert.ErrorIs(t, mint.CheckGitHubAppApproved(p, mint.CallerHuman, r("keylatch/keylatch"), []string{"keylatch/keylatch"}, true), mint.ErrDenied)
	// The deny list wins.
	p = basePolicy()
	p.DenyOwners = []string{"keylatch"}
	assert.ErrorIs(t, mint.CheckGitHubAppApproved(p, mint.CallerHuman, r("keylatch/keylatch"), one, true), mint.ErrDenied)
	// The permission ceiling applies.
	assert.ErrorIs(t, mint.CheckGitHubAppApproved(basePolicy(), mint.CallerHuman, req("keylatch/keylatch", map[string]string{"administration": "write"}), one, true), mint.ErrDenied)
	assert.ErrorIs(t, mint.CheckGitHubAppApproved(basePolicy(), mint.CallerHuman, req("keylatch/keylatch", map[string]string{"contents": "admin"}), one, true), mint.ErrDenied)
	// No policy denies.
	assert.ErrorIs(t, mint.CheckGitHubAppApproved(nil, mint.CallerHuman, r("keylatch/keylatch"), one, true), mint.ErrDenied)
	// A policy that cannot be honoured stays invalid.
	bad := basePolicy()
	bad.MaxTTL = 7200
	assert.ErrorIs(t, mint.CheckGitHubAppApproved(bad, mint.CallerHuman, r("keylatch/keylatch"), one, true), mint.ErrInvalidPolicy)
}

func TestApprovedExceptionIsOnlyForOneRepositoryAndAHuman(t *testing.T) {
	r := req("keylatch/keylatch", contentsWrite)
	two := []string{"keylatch/keylatch", "abugodev/site"}
	one := []string{"keylatch/keylatch"}

	// Several approved repositories: the ordinary caller rule applies.
	assert.ErrorIs(t, mint.CheckGitHubAppApproved(basePolicy(), mint.CallerHuman, r, two, true), mint.ErrDenied)
	assert.NoError(t, mint.CheckGitHubAppApproved(basePolicy(), mint.CallerService, r, two, true))
	// An agent never mints, approved or not.
	assert.ErrorIs(t, mint.CheckGitHubAppApproved(basePolicy(), mint.CallerAgent, r, one, true), mint.ErrDenied)
	// An unknown or empty kind is not a human.
	assert.ErrorIs(t, mint.CheckGitHubAppApproved(basePolicy(), mint.CallerKind(""), r, one, true), mint.ErrDenied)
	assert.ErrorIs(t, mint.CheckGitHubAppApproved(basePolicy(), mint.CallerKind("machine"), r, one, true), mint.ErrDenied)
	// A policy that lists its callers is followed as written: no human exception, and host is not added.
	p := basePolicy()
	p.Callers = []string{"service"}
	assert.ErrorIs(t, mint.CheckGitHubAppApproved(p, mint.CallerHuman, r, one, true), mint.ErrDenied)
	assert.ErrorIs(t, mint.CheckGitHubAppApproved(p, mint.CallerHost, r, one, true), mint.ErrDenied)
	p.Callers = []string{"service", "human"}
	assert.NoError(t, mint.CheckGitHubAppApproved(p, mint.CallerHuman, r, one, true))
	// A request outside the approved list is refused for every kind.
	assert.ErrorIs(t, mint.CheckGitHubAppApproved(basePolicy(), mint.CallerService, req("abugodev/site", contentsWrite), one, true), mint.ErrDenied)
	// Names compare without case, as GitHub does.
	assert.NoError(t, mint.CheckGitHubAppApproved(basePolicy(), mint.CallerHuman, req("Keylatch/Keylatch", contentsWrite), []string{"keylatch/keylatch"}, true))
}

func TestApprovedHumanNeedsAPlatformApprovalUnlessThePolicyNamesHumans(t *testing.T) {
	r := req("keylatch/keylatch", contentsWrite)
	one := []string{"keylatch/keylatch"}

	// A terminal answer alone, under the default callers.
	assert.ErrorIs(t, mint.CheckGitHubAppApproved(basePolicy(), mint.CallerHuman, r, one, false), mint.ErrDenied)
	assert.False(t, mint.AcceptsApprovedHuman(basePolicy(), false))
	assert.True(t, mint.AcceptsApprovedHuman(basePolicy(), true))

	// The defaults spelled out are the owner's choice, whatever the approval.
	p := basePolicy()
	p.Callers = []string{"service", "host"}
	assert.ErrorIs(t, mint.CheckGitHubAppApproved(p, mint.CallerHuman, r, one, true), mint.ErrDenied)
	assert.False(t, mint.AcceptsApprovedHuman(p, true))

	// The owner names humans: a terminal answer is enough.
	p.Callers = []string{"service", "human"}
	assert.NoError(t, mint.CheckGitHubAppApproved(p, mint.CallerHuman, r, one, false))
	assert.True(t, mint.AcceptsApprovedHuman(p, false))
	assert.False(t, mint.AcceptsApprovedHuman(nil, true))
}

func TestLimitedTokenAsksForNoMoreThanPushAndPullRequests(t *testing.T) {
	one := []string{"keylatch/keylatch"}
	for _, perms := range []map[string]string{
		{"issues": "read"}, {"contents": "admin"}, {"metadata": "write"}, {"workflows": "write"}, {"contents": "write", "actions": "read"},
	} {
		p := basePolicy()
		p.PermissionCeiling = map[string]string{"contents": "admin", "metadata": "admin", "issues": "write", "workflows": "write", "actions": "write"}
		assert.ErrorIs(t, mint.CheckGitHubAppApproved(p, mint.CallerService, req("keylatch/keylatch", perms), one, true), mint.ErrDenied, "%v", perms)
	}
	assert.NoError(t, mint.CheckGitHubAppApproved(basePolicy(), mint.CallerService, req("keylatch/keylatch", map[string]string{"contents": "read"}), one, true))
}

func TestLimitedPermissionsAreTheCapCutByThePolicyCeiling(t *testing.T) {
	assert.Equal(t, map[string]string{"contents": "write", "pull_requests": "write", "metadata": "read"}, mint.LimitedPermissions(nil))
	p := basePolicy()
	p.PermissionCeiling = map[string]string{"contents": "read", "pull_requests": "write", "metadata": "admin", "issues": "write"}
	assert.Equal(t, map[string]string{"contents": "read", "pull_requests": "write", "metadata": "read"}, mint.LimitedPermissions(p))
	p.PermissionCeiling = map[string]string{"issues": "write"}
	assert.Empty(t, mint.LimitedPermissions(p))
}
