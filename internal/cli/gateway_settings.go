package cli

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"maps"
	"net"
	"os"
	"path/filepath"
	"slices"

	"github.com/keylatch/keylatch/internal/config"
	"github.com/keylatch/keylatch/internal/gateway"
	"github.com/keylatch/keylatch/internal/llmcontext"
	"github.com/keylatch/keylatch/internal/paths"
	"github.com/keylatch/keylatch/internal/policy/mint"
	"github.com/keylatch/keylatch/internal/version"
)

// gatewaySettings is what `gateway up` serves, read from the operator config
// that `gateway apply` writes.
type gatewaySettings struct {
	Listen         string
	AllowSource    []string
	AllowAnySource bool
	GitHubMint     string
	// ProxyStaticToken is gateway.service.proxy_static_token (nil: unset).
	ProxyStaticToken *bool
}

func settingsFromConfig(cfg config.Config) gatewaySettings {
	if cfg.Gateway == nil || cfg.Gateway.Service == nil {
		return gatewaySettings{}
	}
	s := cfg.Gateway.Service
	return gatewaySettings{Listen: s.Listen, AllowSource: slices.Clone(s.AllowSource), AllowAnySource: s.AllowAnySource, GitHubMint: s.GitHubMint, ProxyStaticToken: clonePtr(s.ProxyStaticToken)}
}

func clonePtr[T any](p *T) *T {
	if p == nil {
		return nil
	}
	v := *p
	return &v
}

// validate refuses settings that would expose the gateway or that no service
// could honour: a wildcard or hostname listen, bad CIDRs, a non-loopback
// listen without a source allowlist (unless explicitly open), bad names.
func (s gatewaySettings) validate() error {
	if s.AllowAnySource && len(s.AllowSource) > 0 {
		return errors.New("allow_any_source cannot be combined with allow_source")
	}
	if _, err := gateway.ParseAllowSources(s.AllowSource); err != nil {
		return err
	}
	if s.GitHubMint != "" && !connectionNameRE.MatchString(s.GitHubMint) {
		return fmt.Errorf("github_mint %q: connection names use letters, digits, '.', '_' and '-'", s.GitHubMint)
	}
	if s.Listen == "" {
		return nil
	}
	if err := validateGatewayListen(s.Listen); err != nil {
		return err
	}
	host, _, _ := net.SplitHostPort(s.Listen)
	if !net.ParseIP(host).IsLoopback() && len(s.AllowSource) == 0 && !s.AllowAnySource {
		return fmt.Errorf("listen address %q is not loopback: set allow_source (CIDRs, for example the VM network) or, to accept any caller that can reach it, allow_any_source", s.Listen)
	}
	return nil
}

// canonicalSources returns the CIDRs masked, the form the gateway compares.
func canonicalSources(in []string) ([]string, error) {
	prefixes, err := gateway.ParseAllowSources(in)
	if err != nil {
		return nil, err
	}
	out := make([]string, 0, len(prefixes))
	for _, p := range prefixes {
		out = append(out, p.String())
	}
	return out, nil
}

// operatorConfigForEdit loads the operator config for modification; a missing
// file starts from the defaults.
func operatorConfigForEdit() (config.Config, string, error) {
	home, err := operatorHome()
	if err != nil {
		return config.Config{}, "", err
	}
	path := paths.DefaultConfig(home)
	cfg, err := operatorConfig()
	if err != nil {
		return config.Config{}, "", err
	}
	if cfg.Version == 0 {
		d := config.Default()
		d.Connections = cfg.Connections
		cfg = d
	}
	return cfg, path, nil
}

// proxyListenersFromConfig lists every configured proxy listener.
func proxyListenersFromConfig(cfg config.Config) []proxyListener {
	var out []proxyListener
	for _, name := range slices.Sorted(maps.Keys(cfg.Connections)) {
		if cp := cfg.Connections[name]; cp.Proxy != nil {
			for _, e := range cp.Proxy.GitHub {
				out = append(out, proxyListener{Addr: e.Listen, Connection: name})
			}
		}
	}
	return out
}

// gatewayInfo is the value-free description of the effective settings served
// by `gateway status --json` and GET /info. It holds no token, key, secret
// file path or vault reference.
type gatewayInfo struct {
	Schema         int      `json:"schema"`
	Version        string   `json:"version"`
	Listen         string   `json:"listen"`
	AllowSource    []string `json:"allow_source"`
	AllowAnySource bool     `json:"allow_any_source"`
	GitHubMint     string   `json:"github_mint"`
	// GitHubMintPolicy is the effective mint.github_app policy of the
	// github_mint connection (null without a connection or a policy). Additive
	// to schema 1.
	GitHubMintPolicy *mintPolicyInfo `json:"github_mint_policy"`
	Proxies          []proxyInfo     `json:"proxies"`
	// ProxyCallerAuth lists the credentials the GitHub proxy accepts:
	// "session" (a gateway token with github.proxy) and, while enabled,
	// "static" (the proxy-token file). Empty without proxies. Additive to
	// schema 1.
	ProxyCallerAuth []string `json:"proxy_caller_auth"`
	CA              *caInfo  `json:"ca,omitempty"`
	// Audit is "off" while the running gateway was started with --no-audit,
	// which turns off the fail-closed audit protection on purpose, and "on"
	// otherwise. Additive to schema 1.
	Audit string `json:"audit"`
}

// mintPolicyInfo lists the effective limits of POST /mint/github: the default
// ceiling and callers are shown when the policy sets none. MaxTTL is seconds.
type mintPolicyInfo struct {
	AllowRepos        []string          `json:"allow_repos"`
	AllowOwners       []string          `json:"allow_owners"`
	DenyOwners        []string          `json:"deny_owners"`
	PermissionCeiling map[string]string `json:"permission_ceiling"`
	Callers           []string          `json:"callers"`
	MaxTTL            int               `json:"max_ttl"`
}

func mintPolicyInfoFor(cfg config.Config, connection string) *mintPolicyInfo {
	cp, ok := cfg.Connections[connection]
	if connection == "" || !ok || cp.Mint == nil || cp.Mint.GitHubApp == nil {
		return nil
	}
	p := cp.Mint.GitHubApp
	return &mintPolicyInfo{
		AllowRepos: append([]string{}, p.AllowRepos...), AllowOwners: append([]string{}, p.AllowOwners...), DenyOwners: append([]string{}, p.DenyOwners...),
		PermissionCeiling: mint.EffectiveCeiling(p), Callers: mint.EffectiveCallers(p), MaxTTL: int(mint.MaxLifetime(p).Seconds()),
	}
}

type proxyInfo struct {
	Listen        string             `json:"listen"`
	Host          string             `json:"host"`
	Connection    string             `json:"connection"`
	Installations []installationInfo `json:"installations"`
}

type installationInfo struct {
	Owner                 string            `json:"owner"`
	Repositories          []string          `json:"repositories"`
	Permissions           map[string]string `json:"permissions"`
	AllowAdminPermissions bool              `json:"allow_admin_permissions"`
}

type caInfo struct {
	SHA256 string `json:"sha256"`
	PEM    string `json:"pem"`
}

// buildGatewayInfo describes cfg with the effective settings in settings. The CA is read from its public certificate file when present.
func buildGatewayInfo(cfg config.Config, settings gatewaySettings, lookup llmcontext.Lookup) gatewayInfo {
	info := gatewayInfo{
		Schema: 1, Version: version.Version,
		Listen: settings.Listen, AllowSource: append([]string{}, settings.AllowSource...),
		AllowAnySource: settings.AllowAnySource, GitHubMint: settings.GitHubMint,
		Proxies: []proxyInfo{}, ProxyCallerAuth: []string{}, Audit: gatewayAuditState(lookup),
	}
	info.GitHubMintPolicy = mintPolicyInfoFor(cfg, settings.GitHubMint)
	for _, pl := range proxyListenersFromConfig(cfg) {
		r, err := proxyGitHubSettings(cfg, pl.Connection, pl.Addr)
		if err != nil {
			continue // invalid entries are reported by `gateway config get`, not served
		}
		pi := proxyInfo{Listen: pl.Addr, Host: r.Host, Connection: pl.Connection, Installations: []installationInfo{}}
		for _, in := range r.Installations {
			pi.Installations = append(pi.Installations, installationInfo{Owner: in.Owner, Repositories: in.Repos, Permissions: maps.Clone(in.Perms), AllowAdminPermissions: in.Admin})
		}
		info.Proxies = append(info.Proxies, pi)
	}
	if len(info.Proxies) > 0 {
		info.ProxyCallerAuth = append(info.ProxyCallerAuth, "session")
		if static, _ := proxyStaticTokenEnabled(settingsFromConfig(cfg), lookup); static {
			info.ProxyCallerAuth = append(info.ProxyCallerAuth, "static")
		}
	}
	if data, err := os.ReadFile(filepath.Join(paths.GatewayDir(lookup), filepath.Base(proxyCACertPath(lookup)))); err == nil {
		if block, _ := pem.Decode(data); block != nil && block.Type == "CERTIFICATE" {
			if cert, err := x509.ParseCertificate(block.Bytes); err == nil {
				sum := sha256.Sum256(cert.Raw)
				info.CA = &caInfo{SHA256: hex.EncodeToString(sum[:]), PEM: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw}))}
			}
		}
	}
	return info
}

func (i gatewayInfo) json() []byte {
	b, _ := json.MarshalIndent(i, "", "  ")
	return append(b, '\n')
}

// gatewayNoAuditMarker is written beside the PID file by a gateway started with
// --no-audit and removed when it stops, so `gateway status` can say that the
// running gateway does not record credential reads.
func gatewayNoAuditMarker(lookup llmcontext.Lookup) string {
	return paths.GatewayPID(lookup) + ".no-audit"
}

// gatewayAuditState is "off" while a gateway started with --no-audit is
// running, and "on" otherwise; a marker left by a gateway that is gone counts
// for nothing.
func gatewayAuditState(lookup llmcontext.Lookup) string {
	if _, err := os.Stat(gatewayNoAuditMarker(lookup)); err != nil {
		return "on"
	}
	if _, running := gateway.IsRunning(paths.GatewayPID(lookup)); !running {
		return "on"
	}
	return "off"
}
