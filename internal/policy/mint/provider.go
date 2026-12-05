package mint

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/keylatch/keylatch/internal/config"
	"github.com/keylatch/keylatch/internal/registry"
	"golang.org/x/net/publicsuffix"
)

// MaxProviderTTL is the longest max_ttl an Azure or OAuth policy may set: the
// provider picks the lifetime of those tokens and Entra ID issues up to 90
// minutes. Every other mint is capped at MaxTTL.
const MaxProviderTTL = 90 * time.Minute

// ErrInvalidProviderPolicy is wrapped when a mint.vault, mint.gcp, mint.azure
// or mint.oauth policy is itself invalid.
var ErrInvalidProviderPolicy = errors.New("invalid mint policy")

func invalid(kind, format string, args ...any) error {
	return fmt.Errorf("%w: mint.%s: %s", ErrInvalidProviderPolicy, kind, fmt.Sprintf(format, args...))
}

func validateCallers(kind string, callers []string) error {
	for _, c := range callers {
		switch CallerKind(c) {
		case CallerService, CallerHost, CallerHuman:
		case CallerAgent:
			return invalid(kind, "agent sessions can never mint")
		default:
			return invalid(kind, "unknown caller kind %q", c)
		}
	}
	return nil
}

func checkCaller(kind string, callers []string, caller CallerKind) error {
	if caller == CallerAgent {
		return fmt.Errorf("%w: agent sessions cannot mint", ErrDenied)
	}
	allowed := defaultCallers
	if len(callers) > 0 {
		allowed = callerKinds(callers)
	}
	if !slices.Contains(allowed, caller) {
		return fmt.Errorf("%w: caller kind %q is not allowed to mint from a %s connection", ErrDenied, caller, kind)
	}
	return nil
}

func ttl(kind string, seconds int, ceiling time.Duration) (time.Duration, error) {
	if seconds < 0 || seconds > int(ceiling/time.Second) {
		return 0, invalid(kind, "max_ttl %d must be between 1 and %d seconds", seconds, int(ceiling.Seconds()))
	}
	if seconds == 0 {
		return MaxTTL, nil
	}
	return time.Duration(seconds) * time.Second, nil
}

// ValidHTTPSEndpoint reports whether raw is an https URL, or http on a
// loopback host (a local test server or SSH tunnel).
func ValidHTTPSEndpoint(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.User != nil {
		return false
	}
	switch u.Scheme {
	case "https":
		return true
	case "http":
		h := u.Hostname()
		return h == "localhost" || h == "127.0.0.1" || h == "::1"
	}
	return false
}

// CheckVault decides whether caller may read path as a dynamic secret and
// returns the lease ceiling. An empty path selects the policy's path.
func CheckVault(p *config.VaultMintPolicy, caller CallerKind, path string) (time.Duration, error) {
	if caller == CallerAgent {
		return 0, fmt.Errorf("%w: agent sessions cannot mint", ErrDenied)
	}
	if p == nil {
		return 0, fmt.Errorf("%w: the connection has no mint.vault policy", ErrDenied)
	}
	if err := validateCallers("vault", p.Callers); err != nil {
		return 0, err
	}
	if strings.Trim(p.Path, "/") == "" {
		return 0, invalid("vault", "path is required")
	}
	lease, err := ttl("vault", p.MaxTTL, MaxTTL)
	if err != nil {
		return 0, err
	}
	if err := checkCaller("vault", p.Callers, caller); err != nil {
		return 0, err
	}
	if path != "" && strings.Trim(path, "/") != strings.Trim(p.Path, "/") {
		return 0, fmt.Errorf("%w: path %q is not the policy's path", ErrDenied, path)
	}
	return lease, nil
}

// CheckGCP decides whether caller may mint a token with scopes and returns the
// scopes to request and the lifetime. No scopes selects all the policy's.
func CheckGCP(p *config.GCPMintPolicy, caller CallerKind, scopes []string) ([]string, time.Duration, error) {
	if caller == CallerAgent {
		return nil, 0, fmt.Errorf("%w: agent sessions cannot mint", ErrDenied)
	}
	if p == nil {
		return nil, 0, fmt.Errorf("%w: the connection has no mint.gcp policy", ErrDenied)
	}
	if err := validateCallers("gcp", p.Callers); err != nil {
		return nil, 0, err
	}
	if !strings.Contains(p.ServiceAccount, "@") || len(p.Scopes) == 0 {
		return nil, 0, invalid("gcp", "service_account (an email) and at least one scope are required")
	}
	life, err := ttl("gcp", p.MaxTTL, MaxTTL)
	if err != nil {
		return nil, 0, err
	}
	if err := checkCaller("gcp", p.Callers, caller); err != nil {
		return nil, 0, err
	}
	granted, err := withinScopes(p.Scopes, scopes)
	return granted, life, err
}

// CheckAzure decides whether caller may mint a token for resource and returns
// the lifetime ceiling. An empty resource selects the policy's.
func CheckAzure(p *config.AzureMintPolicy, caller CallerKind, resource string) (time.Duration, error) {
	if caller == CallerAgent {
		return 0, fmt.Errorf("%w: agent sessions cannot mint", ErrDenied)
	}
	if p == nil {
		return 0, fmt.Errorf("%w: the connection has no mint.azure policy", ErrDenied)
	}
	if err := validateCallers("azure", p.Callers); err != nil {
		return 0, err
	}
	if p.Resource == "" || strings.ContainsAny(p.Resource, " \t\r\n") {
		return 0, invalid("azure", "resource is required")
	}
	if p.Authentication != "" && p.Authentication != "client_secret" && p.Authentication != "federated" {
		return 0, invalid("azure", "authentication must be client_secret or federated")
	}
	life, err := ttl("azure", p.MaxTTL, MaxProviderTTL)
	if err != nil {
		return 0, err
	}
	if err := checkCaller("azure", p.Callers, caller); err != nil {
		return 0, err
	}
	if resource != "" && resource != p.Resource {
		return 0, fmt.Errorf("%w: resource %q is not the policy's resource", ErrDenied, resource)
	}
	if err := validateAPIHosts("azure", p.APIHosts); err != nil {
		return 0, err
	}
	return life, nil
}

// CheckOAuth decides whether caller may mint a token with scopes and returns
// the scopes to request and the lifetime ceiling. No scopes selects all the
// policy's.
func CheckOAuth(p *config.OAuthMintPolicy, caller CallerKind, scopes []string) ([]string, time.Duration, error) {
	if caller == CallerAgent {
		return nil, 0, fmt.Errorf("%w: agent sessions cannot mint", ErrDenied)
	}
	if p == nil {
		return nil, 0, fmt.Errorf("%w: the connection has no mint.oauth policy", ErrDenied)
	}
	if err := validateCallers("oauth", p.Callers); err != nil {
		return nil, 0, err
	}
	if !ValidHTTPSEndpoint(p.TokenEndpoint) || len(p.Scopes) == 0 {
		return nil, 0, invalid("oauth", "token_endpoint (https) and at least one scope are required")
	}
	life, err := ttl("oauth", p.MaxTTL, MaxProviderTTL)
	if err != nil {
		return nil, 0, err
	}
	if err := checkCaller("oauth", p.Callers, caller); err != nil {
		return nil, 0, err
	}
	if err := validateAPIHosts("oauth", p.APIHosts); err != nil {
		return nil, 0, err
	}
	granted, err := withinScopes(p.Scopes, scopes)
	return granted, life, err
}

// OAuthAPIHosts returns the hosts a placeholder session may send an OAuth
// access token to. A policy without any is invalid for a placeholder session.
func OAuthAPIHosts(p *config.OAuthMintPolicy) ([]string, error) {
	if p == nil || len(p.APIHosts) == 0 {
		return nil, invalid("oauth", "api_hosts is required for a placeholder session: name the hosts that take the token, for example mint.oauth.api_hosts: [api.example.com]")
	}
	if err := validateAPIHosts("oauth", p.APIHosts); err != nil {
		return nil, err
	}
	return slices.Clone(p.APIHosts), nil
}

// validateAPIHosts refuses a host list that could send a token to somewhere
// other than a named service on the public internet: a wildcard over a public
// suffix (ICANN or private, such as github.io or azurewebsites.net), a bare or
// single-label name, an IP address in any numeric spelling, a local or
// internal name, or any port other than 443.
func validateAPIHosts(kind string, hosts []string) error {
	for _, h := range hosts {
		if err := registry.ValidateHostPattern(h); err != nil {
			return invalid(kind, "api_hosts: %v", err)
		}
		host := strings.ToLower(strings.TrimSpace(h))
		if sh, port, err := net.SplitHostPort(host); err == nil {
			if port != "443" {
				return invalid(kind, "api_hosts: %q names port %s; only 443 takes a token", h, port)
			}
			host = sh
		}
		if net.ParseIP(strings.Trim(host, "[]")) != nil {
			return invalid(kind, "api_hosts: %q is an IP address; name a DNS host", h)
		}
		base, wildcard := strings.CutPrefix(strings.TrimSuffix(host, "."), "*.")
		if !strings.Contains(base, ".") {
			return invalid(kind, "api_hosts: %q is a single-label name; name a full DNS host", h)
		}
		if base == "localhost" || base == "home.arpa" || slices.ContainsFunc([]string{".localhost", ".local", ".internal", ".home.arpa"}, func(s string) bool { return strings.HasSuffix(base, s) }) {
			return invalid(kind, "api_hosts: %q is a local or internal name", h)
		}
		for _, label := range strings.Split(base, ".") {
			if numericLabel(label) {
				return invalid(kind, "api_hosts: %q has a numeric label, which some resolvers read as an IP address", h)
			}
		}
		if suffix, _ := publicsuffix.PublicSuffix(base); suffix == base {
			if wildcard {
				return invalid(kind, "api_hosts: %q covers every tenant of the public suffix %q; name one host", h, base)
			}
			return invalid(kind, "api_hosts: %q is a public suffix", h)
		}
	}
	return nil
}

// numericLabel reports whether a DNS label is all digits or 0x-prefixed hex,
// the spellings of an IPv4 address that inet_aton accepts.
func numericLabel(label string) bool {
	if label == "" {
		return false
	}
	digits, hex := label, false
	if rest, ok := strings.CutPrefix(label, "0x"); ok {
		digits, hex = rest, true
	}
	if hex && digits == "" {
		return true
	}
	for _, r := range digits {
		if !(r >= '0' && r <= '9' || hex && (r >= 'a' && r <= 'f')) {
			return false
		}
	}
	return true
}

func withinScopes(allowed, requested []string) ([]string, error) {
	for _, s := range allowed {
		if s == "" || strings.ContainsAny(s, " \t\r\n") {
			return nil, fmt.Errorf("%w: every scope must be a nonempty token without whitespace", ErrInvalidProviderPolicy)
		}
	}
	if len(requested) == 0 {
		return slices.Clone(allowed), nil
	}
	for _, s := range requested {
		if !slices.Contains(allowed, s) {
			return nil, fmt.Errorf("%w: scope %q is not in the policy's scopes", ErrDenied, s)
		}
	}
	return slices.Clone(requested), nil
}
