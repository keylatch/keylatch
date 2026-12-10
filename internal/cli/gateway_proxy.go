package cli

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"maps"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/keylatch/keylatch/internal/audit"
	"github.com/keylatch/keylatch/internal/broker/strategies"
	"github.com/keylatch/keylatch/internal/config"
	"github.com/keylatch/keylatch/internal/gateway"
	"github.com/keylatch/keylatch/internal/gateway/token"
	"github.com/keylatch/keylatch/internal/llmcontext"
	"github.com/keylatch/keylatch/internal/paths"
	"github.com/keylatch/keylatch/internal/policy/mint"
	"github.com/keylatch/keylatch/internal/proxy"
	"github.com/keylatch/keylatch/internal/registry"
	"github.com/spf13/cobra"
)

// defaultProxyGitHubPermissions is what the proxy's token carries unless the
// connection's proxy.github.permissions says otherwise: push to branches and
// open or update pull requests.
var defaultProxyGitHubPermissions = map[string]string{
	"contents":      "write",
	"pull_requests": "write",
	"metadata":      "read",
}

// adminPermissions are the GitHub App permissions that can change access or
// settings; a listener must opt in with allow_admin_permissions to request
// them. Any permission at the admin level needs the opt-in too.
var adminPermissions = []string{
	"administration", "organization_administration", "members",
	"organization_custom_org_roles", "organization_custom_roles", "organization_custom_properties",
	"organization_secrets", "organization_self_hosted_runners",
	"organization_personal_access_tokens", "organization_personal_access_token_requests",
	"organization_copilot_seat_management",
}

func proxyCACertPath(lookup llmcontext.Lookup) string {
	return filepath.Join(paths.GatewayDir(lookup), "proxy-ca.pem")
}

func proxyCAKeyPath(lookup llmcontext.Lookup) string {
	return filepath.Join(paths.GatewayDir(lookup), "proxy-ca.key")
}

func proxyCallerTokenPath(lookup llmcontext.Lookup) string {
	return filepath.Join(paths.GatewayDir(lookup), "proxy-token")
}

// loadProxyCA loads or creates the proxy CA, name-constrained to the union of
// hosts. A proxy CA is never created without constraints.
func loadProxyCA(lookup llmcontext.Lookup, hosts []string) (*proxy.CA, error) {
	permitted, err := proxy.PermittedDNS(hosts)
	if err != nil {
		return nil, err
	}
	if len(permitted) == 0 {
		return nil, NewPolicyDeny("proxy: no proxy.github host is configured in the operator config, so there is nothing to constrain the CA to")
	}
	if err := os.MkdirAll(paths.GatewayDir(lookup), 0o700); err != nil {
		return nil, fmt.Errorf("proxy: gateway dir: %w", err)
	}
	return proxy.LoadOrCreateFileCA(proxyCACertPath(lookup), proxyCAKeyPath(lookup), permitted)
}

// configuredProxyHosts lists the hosts of every proxy.github entry.
func configuredProxyHosts(cfg config.Config) []string {
	var hosts []string
	for _, name := range slices.Sorted(maps.Keys(cfg.Connections)) {
		if cp := cfg.Connections[name]; cp.Proxy != nil {
			for _, e := range cp.Proxy.GitHub {
				h := e.Host
				if h == "" {
					h = proxy.DefaultGitHubHost
				}
				hosts = append(hosts, strings.ToLower(h))
			}
		}
	}
	return hosts
}

// ensureProxyCallerToken returns the token callers present in
// Proxy-Authorization, creating the file (mode 0600) on first use. A stable
// file lets an unattended proxy restart without re-provisioning the guest.
func ensureProxyCallerToken(path string) (string, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return "", fmt.Errorf("proxy token: %w", err)
	}
	data, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		b := make([]byte, 32)
		if _, err := rand.Read(b); err != nil {
			return "", fmt.Errorf("proxy token: %w", err)
		}
		tok := hex.EncodeToString(b)
		f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if errors.Is(err, fs.ErrExist) {
			return ensureProxyCallerToken(path)
		}
		if err != nil {
			return "", fmt.Errorf("proxy token: %w", err)
		}
		_, werr := f.WriteString(tok + "\n")
		if cerr := f.Close(); werr == nil {
			werr = cerr
		}
		if werr != nil {
			_ = os.Remove(path)
			return "", fmt.Errorf("proxy token: %w", werr)
		}
		return tok, nil
	}
	if err != nil {
		return "", fmt.Errorf("proxy token: %w", err)
	}
	// Windows reports 0666 for every file; access there is governed by the ACL.
	if st, err := os.Stat(path); err == nil && runtime.GOOS != "windows" && st.Mode().Perm()&0o077 != 0 {
		return "", fmt.Errorf("proxy token: %s must not be readable by group or others (chmod 600)", path)
	}
	tok := strings.TrimSpace(string(data))
	if len(tok) < 32 {
		return "", fmt.Errorf("proxy token: %s is too short; delete it to generate a new one", path)
	}
	return tok, nil
}

type installationResolved struct {
	Owner  string
	Repos  []string
	Perms  map[string]string
	Admin  bool
	Policy *config.GitHubAppMintPolicy
}

type proxyGitHubResolved struct {
	Host          string
	AllowPrivate  bool
	TokensOnly    bool
	Installations []installationResolved
}

// proxyGitHubSettings validates a proxy listener and returns what to mint for
// each installation. An installation's repositories and permissions are its
// allowlist and ceiling; the connection's mint.github_app policy still
// supplies the deny list, caller kinds and token lifetime.
func proxyGitHubSettings(cfg config.Config, connection, listen string) (proxyGitHubResolved, error) {
	var entry *config.GitHubProxyPolicy
	if cp, ok := cfg.Connections[connection]; ok && cp.Proxy != nil {
		for i := range cp.Proxy.GitHub {
			if cp.Proxy.GitHub[i].Listen == listen {
				entry = &cp.Proxy.GitHub[i]
			}
		}
	}
	if entry == nil || len(entry.Installations) == 0 {
		return proxyGitHubResolved{}, NewPolicyDeny("gateway up: connection %q has no proxy.github listener %q with installations in the operator config", connection, listen)
	}
	mintPolicy := githubAppMintPolicy(cfg, connection)
	if mintPolicy == nil {
		return proxyGitHubResolved{}, NewPolicyDeny("gateway up: connection %q has no mint.github_app policy in the operator config; the proxy mints under its deny list and lifetime", connection)
	}
	host := strings.ToLower(entry.Host)
	if host == "" {
		host = proxy.DefaultGitHubHost
	}
	if entry.AllowPrivateHost && !enterpriseServerHost(host) {
		return proxyGitHubResolved{}, NewPolicyDeny("gateway up: proxy.github %s: allow_private_host is for a GitHub Enterprise Server hostname, not %s", listen, host)
	}
	out := proxyGitHubResolved{Host: host, AllowPrivate: entry.AllowPrivateHost, TokensOnly: entry.RepositoryTokensOnly}
	seen := map[string]bool{}
	for _, inst := range entry.Installations {
		r, err := resolveInstallation(inst, mintPolicy)
		if err != nil {
			return proxyGitHubResolved{}, err
		}
		if seen[r.Owner] {
			return proxyGitHubResolved{}, NewPolicyDeny("gateway up: proxy.github %s: owner %q is configured twice", listen, inst.Owner)
		}
		seen[r.Owner] = true
		out.Installations = append(out.Installations, r)
	}
	return out, nil
}

func resolveInstallation(inst config.GitHubInstallationPolicy, mintPolicy *config.GitHubAppMintPolicy) (installationResolved, error) {
	owner := strings.ToLower(inst.Owner)
	if _, _, err := mint.ParseRepository(owner + "/x"); err != nil {
		return installationResolved{}, NewPolicyDeny("gateway up: proxy.github installation owner %q is not an account login", inst.Owner)
	}
	if len(inst.Repositories) == 0 {
		return installationResolved{}, NewPolicyDeny("gateway up: proxy.github installation %q lists no repositories", inst.Owner)
	}
	perms := maps.Clone(inst.Permissions)
	if len(perms) == 0 {
		perms = maps.Clone(defaultProxyGitHubPermissions)
	}
	for k, v := range perms {
		if _, _, perr := mint.ParsePermission(k + "=" + v); perr != nil {
			return installationResolved{}, NewPolicyDeny("gateway up: proxy.github %s permissions: %v", inst.Owner, perr)
		}
		if (slices.Contains(adminPermissions, k) || v == "admin") && !inst.AllowAdminPermissions {
			return installationResolved{}, NewPolicyDeny("gateway up: proxy.github %s permissions: %s=%s needs \"allow_admin_permissions\": true on this installation", inst.Owner, k, v)
		}
	}
	derived := *mintPolicy
	derived.AllowRepos = append(slices.Clone(mintPolicy.AllowRepos), inst.Repositories...)
	derived.PermissionCeiling = maps.Clone(mintPolicy.PermissionCeiling)
	if derived.PermissionCeiling == nil {
		derived.PermissionCeiling = map[string]string{}
	}
	maps.Copy(derived.PermissionCeiling, perms)
	for _, r := range inst.Repositories {
		o, _, perr := mint.ParseRepository(r)
		if perr != nil {
			return installationResolved{}, NewPolicyDeny("gateway up: proxy.github %s repositories: %v", inst.Owner, perr)
		}
		if !strings.EqualFold(o, owner) {
			return installationResolved{}, NewPolicyDeny("gateway up: proxy.github installation %q lists %q, which belongs to another owner", inst.Owner, r)
		}
		if cerr := mint.CheckGitHubApp(&derived, mint.CallerService, mint.Request{Repository: r, Permissions: perms}); cerr != nil {
			return installationResolved{}, NewPolicyDeny("gateway up: mint policy refuses %s for the proxy: %v", r, cerr)
		}
	}
	return installationResolved{Owner: owner, Repos: slices.Clone(inst.Repositories), Perms: perms, Admin: inst.AllowAdminPermissions, Policy: &derived}, nil
}

type gitHubProxyParams struct {
	Connection   string
	Listen       string
	AllowSources []netip.Prefix
	Lookup       llmcontext.Lookup
	Config       config.Config
	Vault        gateway.VaultReader
	Audit        audit.Emitter
	// SigningKey and TokenStorePath verify gateway session tokens presented
	// as the proxy credential (capability github.proxy).
	SigningKey     []byte
	TokenStorePath string
	// APIBase, HTTPClient and Upstream redirect GitHub; tests only.
	APIBase    string
	HTTPClient *http.Client
	Upstream   http.RoundTripper
}

// newGitHubProxy builds the intercepting proxy for one listener: one injector
// per installation, each with its own repositories, permissions and token.
func newGitHubProxy(p gitHubProxyParams) (*proxy.Server, error) {
	if err := validateGatewayListen(p.Listen); err != nil {
		return nil, NewUsageError("gateway up: --proxy-listen: %v", err)
	}
	if !connectionNameRE.MatchString(p.Connection) {
		return nil, NewUsageError("gateway up: --proxy-listen connection %q is not a connection name", p.Connection)
	}
	tmpl, terr := registry.Get(p.Connection)
	if terr != nil || !slices.ContainsFunc(tmpl.Capabilities, func(cp registry.Capability) bool { return cp.Name == mintCapability }) {
		return nil, NewUsageError("gateway up: --proxy-listen connection %q is not a connection type that can mint (use a github-app connection)", p.Connection)
	}
	if !isLoopbackListen(p.Listen) && len(p.AllowSources) == 0 {
		return nil, NewUsageError("gateway up: --proxy-listen %s is not loopback: allow_source is required (set it in the file for `keylatch gateway apply -f FILE`) so the proxy is not reachable from other networks", p.Listen)
	}
	res, err := proxyGitHubSettings(p.Config, p.Connection, p.Listen)
	if err != nil {
		return nil, err
	}
	apiBase, err := proxy.GitHubAPIBase(res.Host)
	if err != nil {
		return nil, NewPolicyDeny("gateway up: proxy.github: %v", err)
	}
	if p.APIBase != "" {
		apiBase = p.APIBase
	}
	ca, err := loadProxyCA(p.Lookup, configuredProxyHosts(p.Config))
	if err != nil {
		return nil, err
	}
	static, _ := proxyStaticTokenEnabled(settingsFromConfig(p.Config), p.Lookup)
	// A listener that takes repository-limited tokens only never takes the
	// static token, whatever the settings say.
	if res.TokensOnly {
		static = false
	}
	var callerToken string
	if static {
		callerToken, err = ensureProxyCallerToken(proxyCallerTokenPath(p.Lookup))
		if err != nil {
			return nil, err
		}
	}
	if !static && (len(p.SigningKey) != 32 || p.TokenStorePath == "") {
		return nil, NewPolicyDeny("gateway up: the proxy static token is off and no gateway token store is available to verify session tokens")
	}

	var injectors []*proxy.GitHubInjector
	for _, inst := range res.Installations {
		inj, err := newInstallationInjector(p, res.Host, apiBase, tmpl.Category, inst)
		if err != nil {
			return nil, err
		}
		injectors = append(injectors, inj)
	}
	set, err := proxy.NewGitHubSet(injectors...)
	if err != nil {
		return nil, err
	}
	return &proxy.Server{
		Addr:               p.Listen,
		CA:                 ca,
		GitHub:             set,
		Token:              callerToken,
		DisableStaticToken: !static,
		SessionAuth:        proxySessionAuth(p.SigningKey, p.TokenStorePath, tokensOnlyRepos(res)),
		AuditEmitter:       p.Audit,
		PrivateHosts:       privateHosts(res),
		AllowNonLoopback:   len(p.AllowSources) > 0,
		SourceAllowed:      sourceAllowedFunc(p.AllowSources),
		UpstreamTransport:  p.Upstream,
	}, nil
}

// enterpriseServerHost reports whether host is a name that can be a GitHub
// Enterprise Server: not an address literal and not a GitHub-operated name.
func enterpriseServerHost(host string) bool {
	if net.ParseIP(host) != nil {
		return false
	}
	for _, operated := range []string{"github.com", "ghe.com", "githubusercontent.com", "github.io", "githubassets.com"} {
		if host == operated || strings.HasSuffix(host, "."+operated) {
			return false
		}
	}
	return true
}

// privateHosts is the host the operator allowed to resolve privately, if any.
func privateHosts(res proxyGitHubResolved) []string {
	if res.AllowPrivate {
		return []string{res.Host}
	}
	return nil
}

// proxyStaticTokenEnabled resolves gateway.service.proxy_static_token: set,
// it decides; unset, the static token is accepted only while its file exists,
// so a proxy configured before session tokens keeps its guests working, and a
// new one never creates the file. auto reports that the default decided.
func proxyStaticTokenEnabled(s gatewaySettings, lookup llmcontext.Lookup) (enabled, auto bool) {
	if s.ProxyStaticToken != nil {
		return *s.ProxyStaticToken, false
	}
	_, err := os.Lstat(proxyCallerTokenPath(lookup))
	return err == nil, true
}

// tokensOnlyRepos is the repositories a listener serves when it takes only
// repository-limited tokens, and nil when it takes the usual credentials.
func tokensOnlyRepos(res proxyGitHubResolved) []string {
	if !res.TokensOnly {
		return nil
	}
	var repos []string
	for _, in := range res.Installations {
		repos = append(repos, in.Repos...)
	}
	return repos
}

// proxySessionAuth accepts a gateway session token with the github.proxy
// capability. Verify checks signature, expiry, revocation, the record's MAC,
// a nonce binding against the request and consumes a use of a use-limited
// token. The installation is still picked by the proxy user name.
//
// With only set, the listener takes nothing but a token whose signed
// repository limit covers every repository in only: a token made for one VM
// works on no listener that serves another repository. A release that does not
// know the limit refuses such a token, because its one capability is unknown.
func proxySessionAuth(signingKey []byte, storePath string, only []string) func(*http.Request, string) bool {
	if len(signingKey) != 32 || storePath == "" {
		return nil
	}
	return func(r *http.Request, presented string) bool {
		// A gateway token is a JWT; anything else is not worth a store read.
		if strings.Count(presented, ".") != 2 {
			return false
		}
		t, err := token.Verify(presented, r, signingKey, storePath)
		if err != nil {
			return false
		}
		if only != nil {
			return token.HasCapability(t, token.ProxyRepositoryCapability) && coversRepositories(t.Repositories, only)
		}
		return token.HasCapability(t, gateway.ProxyGitHubCapability)
	}
}

func newInstallationInjector(p gitHubProxyParams, host, apiBase, category string, inst installationResolved) (*proxy.GitHubInjector, error) {
	opts := &gateway.GitHubMintOptions{Connection: p.Connection, Namespace: "default", Category: category, Policy: inst.Policy, APIBase: apiBase, HTTPClient: p.HTTPClient}
	maxLife := mint.MaxLifetime(inst.Policy)
	minter := func(ctx context.Context) (string, time.Time, error) {
		ctx = audit.WithEmitter(ctx, p.Audit)
		strategy, err := gateway.NewGitHubAppStrategy(ctx, p.Vault, opts, inst.Repos[0])
		if err != nil {
			logMintFailure(p.Connection, host, inst, mintKeyUnreadable, 0)
			return "", time.Time{}, errors.New("the GitHub App credential is not available")
		}
		tok, err := strategy.MintScopedRepos(ctx, strategies.GitHubAppReposScope{Repositories: inst.Repos, Permissions: inst.Perms}, maxLife)
		if err != nil {
			kind, status := classifyMintError(err)
			logMintFailure(p.Connection, host, inst, kind, status)
			return "", time.Time{}, errors.New("GitHub did not issue a matching token")
		}
		defer tok.Zero()
		return string(tok.Token), tok.ExpiresAt, nil
	}
	inj, err := proxy.NewGitHubInjector(host, inst.Repos, minter)
	if err != nil {
		return nil, err
	}
	permList := make([]string, 0, len(inst.Perms))
	for _, k := range slices.Sorted(maps.Keys(inst.Perms)) {
		permList = append(permList, k+"="+inst.Perms[k])
	}
	// A token whose mint cannot be recorded is discarded, never injected.
	inj.Revoke = func(ctx context.Context, tok string) error {
		strategy, err := gateway.NewGitHubAppStrategy(ctx, p.Vault, opts, inst.Repos[0])
		if err != nil {
			return err
		}
		return strategy.Revoke(ctx, []byte(tok))
	}
	inj.OnMint = func(exp time.Time, err error) error {
		// Without an audit log (gateway up --no-audit) nothing is recorded and
		// nothing is refused for want of a record.
		if p.Audit == nil {
			return nil
		}
		extra := map[string]any{
			"connection":   p.Connection,
			"host":         host,
			"owner":        inst.Owner,
			"repositories": strings.Join(inst.Repos, ","),
			"permissions":  strings.Join(permList, ","),
			"caller_kind":  string(mint.CallerService),
			"via":          "proxy",
		}
		outcome := audit.OutcomeOK
		if err != nil {
			outcome, extra["reason"] = audit.OutcomeError, "mint_failed"
		} else {
			extra["expires_at"] = exp.UTC().Format(time.RFC3339)
		}
		return p.Audit.Emit(context.Background(), audit.Event{Timestamp: time.Now().UTC(), Action: audit.ActionMint, Outcome: outcome, RuntimeMode: "placeholder", Extra: extra})
	}
	return inj, nil
}

// Why a proxy mint failed, for the host log. The guest only sees 503
// credential_unavailable.
const (
	mintKeyUnreadable  = "key_unreadable"
	mintGitHubRefused  = "github_refused"
	mintReplyMismatch  = "reply_mismatch"
	mintGitHubNoAnswer = "github_unreachable"
)

var mintLog proxy.LogLimiter

// classifyMintError names the cause of a failed token request. It reads the
// error's type, never its text, which could carry what GitHub answered.
func classifyMintError(err error) (kind string, status int) {
	var refused *strategies.GitHubRefusedError
	switch {
	case errors.As(err, &refused):
		return mintGitHubRefused, refused.Status
	case errors.Is(err, strategies.ErrScopeMismatch):
		return mintReplyMismatch, 0
	default:
		return mintGitHubNoAnswer, 0
	}
}

// mintFix tells the operator what to do about each failure.
func mintFix(kind string, status int) string {
	switch kind {
	case mintKeyUnreadable:
		return "the App id, private key or installation id of the connection cannot be read from the backend: run `keylatch connection test github-app` and `keylatch gateway status --check-backend`, then re-add the connection if a field is missing"
	case mintReplyMismatch:
		return "GitHub issued a token for other repositories or permissions than requested, and it was revoked: check the installation's repositories and permissions against the App's settings"
	case mintGitHubNoAnswer:
		return "GitHub could not be reached or answered with something unreadable: check the host's network and DNS"
	}
	switch status {
	case http.StatusUnauthorized:
		return "GitHub did not accept the App's credentials: check the app_id and that the private key is a current key of the App"
	case http.StatusForbidden:
		return "the App may not create this token: check that the App is not suspended and has the requested permissions"
	case http.StatusNotFound:
		return "GitHub does not know this installation id: check installation_<owner> of the connection and that the App is installed on the account"
	case http.StatusUnprocessableEntity:
		return "a repository listed for this installation does not exist or the App is not installed on it: fix the repositories of the installation, or install the App on them"
	}
	return "see the HTTP status; check the App's settings on GitHub"
}

// logMintFailure writes one value-free line on the host: never a key, token,
// reference or anything GitHub answered. It is rate-limited per installation
// and cause so a guest that retries cannot flood the log.
func logMintFailure(connection, host string, inst installationResolved, kind string, status int) {
	if !mintLog.Allow(connection + "|" + host + "|" + inst.Owner + "|" + kind + "|" + strconv.Itoa(status)) {
		return
	}
	attrs := []any{
		"cause", kind, "connection", connection, "owner", inst.Owner, "host", host,
		"repositories", strings.Join(inst.Repos, ","),
	}
	if status != 0 {
		attrs = append(attrs, "http_status", status)
	}
	attrs = append(attrs, "fix", mintFix(kind, status))
	slog.Error("github proxy could not mint an installation token; guests get 503 credential_unavailable", attrs...)
}

type proxyListener struct{ Addr, Connection string }

// parseProxyListeners splits repeated --proxy-listen <addr>=<connection>
// values: an ad-hoc selection of the configured listeners to run.
func parseProxyListeners(values []string) ([]proxyListener, error) {
	var out []proxyListener
	seen := map[string]bool{}
	for _, v := range values {
		addr, conn, ok := strings.Cut(v, "=")
		if !ok || addr == "" || conn == "" {
			return nil, fmt.Errorf("--proxy-listen %q: use <ip:port>=<connection>", v)
		}
		if seen[addr] {
			return nil, fmt.Errorf("--proxy-listen %q is given twice", addr)
		}
		seen[addr] = true
		out = append(out, proxyListener{Addr: addr, Connection: conn})
	}
	return out, nil
}

func sourceAllowedFunc(prefixes []netip.Prefix) func(string) bool {
	if len(prefixes) == 0 {
		return nil
	}
	return func(remote string) bool { return gateway.SourceAllowed(prefixes, remote) }
}

func isLoopbackListen(addr string) bool {
	ap, err := netip.ParseAddrPort(addr)
	return err == nil && ap.Addr().IsLoopback()
}

func newProxyCACmd() *cobra.Command {
	cmd := &cobra.Command{Use: "ca", Short: "The certificate authority guests trust for the GitHub proxy"}
	cmd.AddCommand(&cobra.Command{
		Use:   "print",
		Short: "Print the proxy CA certificate (PEM, no key); creates the CA on first use",
		Long: `Print the proxy CA certificate as PEM for a guest to trust. The private key stays on the
host (mode 0600) and is never printed. The certificate is name-constrained to the
hosts of the configured proxy.github entries (and their subdomains), so trusting it does not
let the proxy vouch for any other site.

On the host, "keylatch gateway status --json | jq -r .proxy_ca_pem" prints it; in the guest, install it as /usr/local/share/ca-certificates/keylatch-proxy.crt and run update-ca-certificates.`,
		Args: cobra.NoArgs,
		RunE: func(c *cobra.Command, _ []string) error {
			cfg, err := mintPolicyConfig()
			if err != nil {
				return NewPolicyDeny("proxy ca print: the operator config cannot be read: %v", err)
			}
			ca, err := loadProxyCA(llmcontext.DefaultLookup, configuredProxyHosts(cfg))
			if err != nil {
				return err
			}
			_, err = c.OutOrStdout().Write(ca.CertPEM())
			return err
		},
	})
	return cmd
}

func newProxyTokenCmd() *cobra.Command {
	cmd := &cobra.Command{Use: "token", Short: "The token guests present to the GitHub proxy"}
	cmd.AddCommand(&cobra.Command{
		Use:   "print",
		Short: "Print the static proxy caller token (deprecated; guests can present a gateway token with github.proxy); not available in an LLM session",
		Args:  cobra.NoArgs,
		RunE: func(c *cobra.Command, _ []string) error {
			lookup := llmcontext.DefaultLookup
			if llmcontext.IsLLMSession(lookup) {
				return NewSecurityBlock("proxy token print: refused in an LLM session; run it from your own shell")
			}
			cfg, err := mintPolicyConfig()
			if err != nil {
				return NewPolicyDeny("proxy token print: the operator config cannot be read: %v", err)
			}
			// Creating the file would turn the static token on again (it is
			// accepted while the file exists unless the config says otherwise).
			if static, _ := proxyStaticTokenEnabled(settingsFromConfig(cfg), lookup); !static {
				return NewPolicyDeny("proxy token print: the static proxy token is not in use; give each guest a gateway token instead (keylatch gateway token create GUEST --allow github.proxy), or set proxy_static_token true to keep the old token")
			}
			tok, err := ensureProxyCallerToken(proxyCallerTokenPath(lookup))
			if err != nil {
				return err
			}
			fmt.Fprintln(c.OutOrStdout(), tok)
			return nil
		},
	})
	return cmd
}

// coversRepositories reports whether every repository in need is in limit.
func coversRepositories(limit, need []string) bool {
	if len(limit) == 0 || len(need) == 0 {
		return false
	}
	for _, r := range need {
		if !slices.ContainsFunc(limit, func(l string) bool { return strings.EqualFold(l, r) }) {
			return false
		}
	}
	return true
}
