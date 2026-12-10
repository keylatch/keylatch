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

// limitedCeiling is the most a repository-limited token may ask for: push to
// branches and open or update pull requests, read metadata.
var limitedCeiling = map[string]string{"contents": "write", "pull_requests": "write", "metadata": "read"}

// LimitedPermissions is what a repository-limited token gets when it names no
// permissions: the limited ceiling cut down to the policy's own ceiling.
func LimitedPermissions(p *config.GitHubAppMintPolicy) map[string]string {
	out := map[string]string{}
	for k, v := range EffectiveCeiling(p) {
		if lim, ok := limitedCeiling[k]; ok {
			out[k] = lower(lim, v)
		}
	}
	return out
}

func lower(a, b string) string {
	if levelRank[a] <= levelRank[b] {
		return a
	}
	return b
}

// AcceptsApprovedHuman reports whether a person's token approved for one
// repository can mint under p: the policy lists "human" among its callers, or
// lists none and the person approved with the platform's own confirmation.
func AcceptsApprovedHuman(p *config.GitHubAppMintPolicy, platformApproved bool) bool {
	if p == nil {
		return false
	}
	if len(p.Callers) > 0 {
		return slices.Contains(callerKinds(p.Callers), CallerHuman)
	}
	return platformApproved
}

// CheckGitHubAppApproved decides a mint for a token whose signed claim names
// the repositories a person approved for it.
//
// The request must name one of them, whoever asks, and may ask for no more
// than push, pull request and metadata access. A person's token (the caller
// kind "human") with exactly one approved repository may then mint for that
// repository although the default caller rule admits only service and host,
// but only when the person approved it with the platform's own confirmation
// (platformApproved): a terminal answer alone can come from any program that
// owns a terminal. A policy that lists its callers is followed as written,
// with or without "human", and a token approved for several repositories gets
// no exception. An agent never mints. The deny list, the owner and repository
// allow lists, the permission ceiling and the lifetime limit apply as for any
// caller, and a nil policy denies.
func CheckGitHubAppApproved(p *config.GitHubAppMintPolicy, caller CallerKind, req Request, approved []string, platformApproved bool) error {
	if !containsFold(approved, req.Repository) {
		return fmt.Errorf("%w: %q is not a repository this token was approved for", ErrDenied, req.Repository)
	}
	for k, v := range req.Permissions {
		lim, ok := limitedCeiling[k]
		if !ok || levelRank[v] == 0 || levelRank[v] > levelRank[lim] {
			return fmt.Errorf("%w: permission %s=%s is above what a repository-limited token may ask for", ErrDenied, k, v)
		}
	}
	if caller != CallerHuman || len(approved) != 1 || p == nil || len(p.Callers) > 0 || !platformApproved {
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
