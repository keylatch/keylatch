// Package mint decides whether a scoped credential may be minted. Every
// check here runs before any key material is read.
package mint

import (
	"errors"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/keylatch/keylatch/internal/callerkind"
	"github.com/keylatch/keylatch/internal/config"
)

// CallerKind classifies who is asking for a mint.
type CallerKind = callerkind.Kind

// Caller kinds.
const (
	CallerAgent   = callerkind.Agent
	CallerHuman   = callerkind.Human
	CallerHost    = callerkind.Host
	CallerService = callerkind.Service
)

// MaxTTL is the ceiling for max_ttl and the default when it is unset.
const MaxTTL = time.Hour

// ErrDenied is wrapped by every policy refusal.
var ErrDenied = errors.New("mint denied by policy")

// ErrInvalidPolicy is wrapped when the configured policy itself is invalid.
var ErrInvalidPolicy = errors.New("invalid mint.github_app policy")

var (
	ownerRe      = regexp.MustCompile(`^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})$`)
	repoNameRe   = regexp.MustCompile(`^[A-Za-z0-9._-]{1,100}$`)
	permissionRe = regexp.MustCompile(`^[a-z][a-z_]{0,63}$`)
)

var levelRank = map[string]int{"read": 1, "write": 2, "admin": 3}

var defaultCallers = []CallerKind{CallerService, CallerHost}

// defaultCeiling applies when a policy sets no permission_ceiling: push to
// branches and open or update pull requests, nothing administrative.
var defaultCeiling = map[string]string{"contents": "write", "pull_requests": "write", "metadata": "read"}

// EffectiveCeiling is the policy's permission ceiling, or the default ceiling
// (contents:write, pull_requests:write, metadata:read) when it sets none.
func EffectiveCeiling(p *config.GitHubAppMintPolicy) map[string]string {
	if p != nil && len(p.PermissionCeiling) > 0 {
		return maps.Clone(p.PermissionCeiling)
	}
	return maps.Clone(defaultCeiling)
}

// EffectiveCallers is the policy's caller kinds, or the default (service, host).
func EffectiveCallers(p *config.GitHubAppMintPolicy) []string {
	if p != nil && len(p.Callers) > 0 {
		return slices.Clone(p.Callers)
	}
	return []string{string(CallerService), string(CallerHost)}
}

// Request is one GitHub App mint request.
type Request struct {
	Repository  string // owner/name
	Permissions map[string]string
}

// ParseRepository validates an owner/name pair.
func ParseRepository(s string) (owner, name string, err error) {
	owner, name, ok := strings.Cut(s, "/")
	if !ok || !ownerRe.MatchString(owner) || !repoNameRe.MatchString(name) || name == "." || name == ".." {
		return "", "", fmt.Errorf("repository %q must be owner/name", s)
	}
	return owner, name, nil
}

// ParsePermission validates one k=v permission flag.
func ParsePermission(s string) (key, level string, err error) {
	key, level, ok := strings.Cut(s, "=")
	if !ok || !permissionRe.MatchString(key) {
		return "", "", fmt.Errorf("permission %q must be name=read|write|admin", s)
	}
	if _, known := levelRank[level]; !known {
		return "", "", fmt.Errorf("permission %q: level must be read, write or admin", s)
	}
	return key, level, nil
}

// Validate checks a policy for values that can never be honoured.
func Validate(p *config.GitHubAppMintPolicy) error {
	if p.MaxTTL < 0 || time.Duration(p.MaxTTL)*time.Second > MaxTTL {
		return fmt.Errorf("%w: max_ttl %d must be between 1 and %d seconds", ErrInvalidPolicy, p.MaxTTL, int(MaxTTL.Seconds()))
	}
	for _, c := range p.Callers {
		switch CallerKind(c) {
		case CallerService, CallerHost, CallerHuman:
		case CallerAgent:
			return fmt.Errorf("%w: agent sessions can never mint", ErrInvalidPolicy)
		default:
			return fmt.Errorf("%w: unknown caller kind %q", ErrInvalidPolicy, c)
		}
	}
	for _, c := range p.PlaceholderCallers {
		switch CallerKind(c) {
		case CallerService, CallerHost, CallerHuman, CallerAgent:
		default:
			return fmt.Errorf("%w: unknown placeholder caller kind %q", ErrInvalidPolicy, c)
		}
	}
	for k, v := range p.PermissionCeiling {
		if _, _, err := ParsePermission(k + "=" + v); err != nil {
			return fmt.Errorf("%w: permission_ceiling: %v", ErrInvalidPolicy, err)
		}
	}
	for _, r := range p.AllowRepos {
		if _, _, err := ParseRepository(r); err != nil {
			return fmt.Errorf("%w: allow_repos: %v", ErrInvalidPolicy, err)
		}
	}
	return nil
}

// MaxLifetime returns the policy's token lifetime ceiling.
func MaxLifetime(p *config.GitHubAppMintPolicy) time.Duration {
	if p.MaxTTL == 0 {
		return MaxTTL
	}
	return time.Duration(p.MaxTTL) * time.Second
}

// CheckGitHubApp applies, in order: the caller policy, the owner deny list
// (which wins over every allow), the owner and repository allowlists, and
// the permission ceiling (the default ceiling when none is set). A nil policy
// denies.
func CheckGitHubApp(p *config.GitHubAppMintPolicy, caller CallerKind, req Request) error {
	if caller == CallerAgent {
		return fmt.Errorf("%w: agent sessions cannot mint", ErrDenied)
	}
	if p == nil {
		return fmt.Errorf("%w: the connection has no mint.github_app policy", ErrDenied)
	}
	if err := Validate(p); err != nil {
		return err
	}
	allowed := defaultCallers
	if len(p.Callers) > 0 {
		allowed = callerKinds(p.Callers)
	}
	if !slices.Contains(allowed, caller) {
		return fmt.Errorf("%w: caller kind %q is not allowed to mint", ErrDenied, caller)
	}
	return checkScope(p, req)
}

// CheckGitHubAppApproved decides a mint for a token whose signed claim names
// the repositories a person approved for it.
//
// The request must name one of them, whoever asks. A person's token with
// exactly one approved repository (the caller kind "human") may then mint for
// that repository although the default caller rule admits only service and
// host: the person's approval of that one repository is the grant. This
// relaxes the default only. A policy that lists its callers is followed as
// written, a token approved for several repositories gets no exception, and
// an agent never mints. The deny list, the owner and repository allow lists,
// the permission ceiling and the lifetime limit apply as for any caller, and
// a nil policy denies.
func CheckGitHubAppApproved(p *config.GitHubAppMintPolicy, caller CallerKind, req Request, approved []string) error {
	if !containsFold(approved, req.Repository) {
		return fmt.Errorf("%w: %q is not a repository this token was approved for", ErrDenied, req.Repository)
	}
	if caller != CallerHuman || len(approved) != 1 || p == nil || len(p.Callers) > 0 {
		return CheckGitHubApp(p, caller, req)
	}
	if err := Validate(p); err != nil {
		return err
	}
	return checkScope(p, req)
}

// CheckGitHubAppPlaceholder decides whether a caller may run a command whose
// GitHub credential is a placeholder backed by a token minted for req. Unlike
// CheckGitHubApp it admits agent sessions when the policy lists them in
// placeholder_callers, because the token never reaches the caller. The scope
// checks are the same.
func CheckGitHubAppPlaceholder(p *config.GitHubAppMintPolicy, caller CallerKind, req Request) error {
	if p == nil {
		return fmt.Errorf("%w: the connection has no mint.github_app policy", ErrDenied)
	}
	if err := Validate(p); err != nil {
		return err
	}
	if !slices.Contains(callerKinds(p.PlaceholderCallers), caller) {
		return fmt.Errorf("%w: caller kind %q is not allowed to use minted tokens through a placeholder", ErrDenied, caller)
	}
	return checkScope(p, req)
}

func callerKinds(names []string) []CallerKind {
	out := make([]CallerKind, len(names))
	for i, n := range names {
		out[i] = CallerKind(n)
	}
	return out
}

func checkScope(p *config.GitHubAppMintPolicy, req Request) error {
	owner, _, err := ParseRepository(req.Repository)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrDenied, err)
	}
	if containsFold(p.DenyOwners, owner) {
		return fmt.Errorf("%w: owner %q is on the deny list", ErrDenied, owner)
	}
	if !containsFold(p.AllowOwners, owner) && !containsFold(p.AllowRepos, req.Repository) {
		return fmt.Errorf("%w: %q is not in allow_owners or allow_repos", ErrDenied, req.Repository)
	}

	if len(req.Permissions) == 0 {
		return fmt.Errorf("%w: at least one permission is required", ErrDenied)
	}
	ceilings := EffectiveCeiling(p)
	for k, v := range req.Permissions {
		ceiling, ok := ceilings[k]
		if !ok {
			return fmt.Errorf("%w: permission %q is above the ceiling (not granted)", ErrDenied, k)
		}
		if levelRank[v] == 0 || levelRank[v] > levelRank[ceiling] {
			return fmt.Errorf("%w: permission %s=%s is above the ceiling %s=%s", ErrDenied, k, v, k, ceiling)
		}
	}
	return nil
}

func containsFold(list []string, s string) bool {
	return slices.ContainsFunc(list, func(v string) bool { return strings.EqualFold(v, s) })
}
