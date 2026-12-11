package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/santhosh-tekuri/jsonschema/v5"
	"github.com/spf13/cobra"

	"github.com/keylatch/keylatch/internal/audit"
	"github.com/keylatch/keylatch/internal/config"
	"github.com/keylatch/keylatch/internal/llmcontext"
	"github.com/keylatch/keylatch/internal/policy/mint"
	"github.com/keylatch/keylatch/internal/presence"
	"github.com/keylatch/keylatch/schemas"
)

const restartHint = "restart the service to apply (systemd: systemctl --user restart keylatch-gateway.service; macOS: launchctl kickstart -k gui/$(id -u)/io.keylatch.gateway)"

// applySchemaVersion is the schema_version `gateway apply` reads and
// `gateway status --json` reports as its "config" member.
const applySchemaVersion = 1

// gatewayApplyFile is the desired state of everything the gateway serves.
// It mirrors the operator config, flattened: gateway.service becomes the top
// level, and each github-app connection holds its mint policy and proxies.
type gatewayApplyFile struct {
	SchemaVersion  int      `json:"schema_version"`
	Listen         string   `json:"listen,omitempty"`
	AllowSource    []string `json:"allow_source,omitempty"`
	AllowAnySource bool     `json:"allow_any_source,omitempty"`
	GitHubMint     string   `json:"github_mint,omitempty"`
	// ProxyStaticToken: see config.GatewayServiceConfig.ProxyStaticToken.
	ProxyStaticToken *bool                      `json:"proxy_static_token,omitempty"`
	Connections      map[string]applyConnection `json:"connections,omitempty"`
}

type applyConnection struct {
	MintPolicy *applyMintPolicy `json:"mint_policy,omitempty"`
	Proxies    []applyProxy     `json:"proxies,omitempty"`
}

type applyMintPolicy struct {
	AllowRepos         []string          `json:"allow_repos,omitempty"`
	AllowOwners        []string          `json:"allow_owners,omitempty"`
	DenyOwners         []string          `json:"deny_owners,omitempty"`
	PermissionCeiling  map[string]string `json:"permission_ceiling,omitempty"`
	Callers            []string          `json:"callers,omitempty"`
	PlaceholderCallers []string          `json:"placeholder_callers,omitempty"`
	MaxTTL             string            `json:"max_ttl,omitempty"`
}

type applyProxy struct {
	Listen               string              `json:"listen"`
	Host                 string              `json:"host,omitempty"`
	AllowPrivateHost     bool                `json:"allow_private_host,omitempty"`
	RepositoryTokensOnly bool                `json:"repository_tokens_only,omitempty"`
	Installations        []applyInstallation `json:"installations"`
}

type applyInstallation struct {
	Owner                 string            `json:"owner"`
	Repositories          []string          `json:"repositories"`
	Permissions           map[string]string `json:"permissions,omitempty"`
	AllowAdminPermissions bool              `json:"allow_admin_permissions,omitempty"`
}

var compiledApplySchema = sync.OnceValues(func() (*jsonschema.Schema, error) {
	c := jsonschema.NewCompiler()
	c.Draft = jsonschema.Draft2020
	if err := c.AddResource("gateway-apply.schema.json", bytes.NewReader(schemas.GatewayApply)); err != nil {
		return nil, err
	}
	return c.Compile("gateway-apply.schema.json")
})

// parseApplyFile checks data against the published schema, then decodes it.
// Unknown keys are refused so a typo is never silently ignored.
func parseApplyFile(data []byte) (gatewayApplyFile, error) {
	schema, err := compiledApplySchema()
	if err != nil {
		return gatewayApplyFile{}, fmt.Errorf("gateway apply schema: %w", err)
	}
	var generic any
	if err := json.Unmarshal(data, &generic); err != nil {
		return gatewayApplyFile{}, fmt.Errorf("not valid JSON: %w", err)
	}
	if err := schema.Validate(generic); err != nil {
		var ve *jsonschema.ValidationError
		if errors.As(err, &ve) {
			for len(ve.Causes) > 0 {
				ve = ve.Causes[0]
			}
			loc := ve.InstanceLocation
			if loc == "" {
				loc = "document"
			}
			return gatewayApplyFile{}, fmt.Errorf("does not match schema_version %d: %s: %s", applySchemaVersion, loc, ve.Message)
		}
		return gatewayApplyFile{}, err
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var f gatewayApplyFile
	if err := dec.Decode(&f); err != nil {
		return gatewayApplyFile{}, err
	}
	return f, nil
}

// applyToConfig returns cfg with the managed settings replaced by f: the
// gateway.service block, the proxy.github listeners of every connection (a
// connection missing from f keeps none), and the mint.github_app policy of
// every connection f lists. Everything else in cfg is left as it is.
func applyToConfig(cfg config.Config, f gatewayApplyFile) (config.Config, error) {
	out := cfg
	out.Connections = maps.Clone(cfg.Connections)
	if out.Connections == nil {
		out.Connections = map[string]config.ConnectionPolicy{}
	}
	if cfg.Gateway != nil {
		g := *cfg.Gateway
		out.Gateway = &g
	}
	if err := storeGatewaySettings(&out, gatewaySettings{Listen: f.Listen, AllowSource: slices.Clone(f.AllowSource), AllowAnySource: f.AllowAnySource, GitHubMint: f.GitHubMint, ProxyStaticToken: clonePtr(f.ProxyStaticToken)}); err != nil {
		return cfg, err
	}
	if out.Gateway != nil && *out.Gateway == (config.GatewayConfig{}) && cfg.Gateway == nil {
		out.Gateway = nil
	}
	for name, cp := range out.Connections {
		if _, listed := f.Connections[name]; !listed && cp.Proxy != nil {
			cp.Proxy = nil
			out.Connections[name] = cp
		}
	}
	for _, name := range slices.Sorted(maps.Keys(f.Connections)) {
		ac := f.Connections[name]
		if !connectionNameRE.MatchString(name) {
			return cfg, fmt.Errorf("connections: %q is not a connection name", name)
		}
		cp := out.Connections[name]
		if cp.Mint != nil {
			m := *cp.Mint
			cp.Mint = &m
		} else {
			cp.Mint = &config.MintPolicy{}
		}
		pol, err := ac.MintPolicy.toConfig()
		if err != nil {
			return cfg, fmt.Errorf("connections.%s.mint_policy: %w", name, err)
		}
		cp.Mint.GitHubApp = pol
		cp.Proxy = nil
		for _, p := range ac.Proxies {
			if err := validateGatewayListen(p.Listen); err != nil {
				return cfg, fmt.Errorf("connections.%s.proxies: %w", name, err)
			}
			e := config.GitHubProxyPolicy{Listen: p.Listen, Host: p.Host, AllowPrivateHost: p.AllowPrivateHost, RepositoryTokensOnly: p.RepositoryTokensOnly}
			for _, in := range p.Installations {
				e.Installations = append(e.Installations, config.GitHubInstallationPolicy{
					Owner: in.Owner, Repositories: slices.Clone(in.Repositories),
					Permissions: maps.Clone(in.Permissions), AllowAdminPermissions: in.AllowAdminPermissions,
				})
			}
			if cp.Proxy == nil {
				cp.Proxy = &config.ProxyPolicy{}
			}
			if slices.ContainsFunc(cp.Proxy.GitHub, func(x config.GitHubProxyPolicy) bool { return x.Listen == p.Listen }) {
				return cfg, fmt.Errorf("connections.%s.proxies: listen %s is given twice", name, p.Listen)
			}
			cp.Proxy.GitHub = append(cp.Proxy.GitHub, e)
		}
		out.Connections[name] = cp
	}
	if f.GitHubMint != "" {
		if _, ok := f.Connections[f.GitHubMint]; !ok {
			return cfg, fmt.Errorf("github_mint %q is not one of the connections in the file", f.GitHubMint)
		}
	}
	if err := checkProxyEntryConflicts(out); err != nil {
		return cfg, err
	}
	for _, pl := range proxyListenersFromConfig(out) {
		if _, err := proxyGitHubSettings(out, pl.Connection, pl.Addr); err != nil {
			return cfg, err
		}
		// `gateway up` refuses this at start; say so before writing.
		if !isLoopbackListen(pl.Addr) && len(settingsFromConfig(out).AllowSource) == 0 {
			return cfg, fmt.Errorf("proxy listener %s is not loopback: allow_source is required so the proxy is not reachable from other networks", pl.Addr)
		}
	}
	return out, nil
}

// storeGatewaySettings validates s and writes it into cfg's gateway.service.
func storeGatewaySettings(cfg *config.Config, s gatewaySettings) error {
	srcs, err := canonicalSources(s.AllowSource)
	if err != nil {
		return err
	}
	s.AllowSource = srcs
	if err := s.validate(); err != nil {
		return err
	}
	if cfg.Gateway == nil {
		cfg.Gateway = &config.GatewayConfig{}
	}
	if s.Listen == "" && len(s.AllowSource) == 0 && !s.AllowAnySource && s.GitHubMint == "" && s.ProxyStaticToken == nil {
		cfg.Gateway.Service = nil
		return nil
	}
	cfg.Gateway.Service = &config.GatewayServiceConfig{Listen: s.Listen, AllowSource: s.AllowSource, AllowAnySource: s.AllowAnySource, GitHubMint: s.GitHubMint, ProxyStaticToken: clonePtr(s.ProxyStaticToken)}
	return nil
}

// checkProxyEntryConflicts refuses two listeners on one address.
func checkProxyEntryConflicts(cfg config.Config) error {
	seen := map[string]string{}
	for _, pl := range proxyListenersFromConfig(cfg) {
		if prev, dup := seen[pl.Addr]; dup {
			return fmt.Errorf("listen address %s is used by connections %s and %s", pl.Addr, prev, pl.Connection)
		}
		seen[pl.Addr] = pl.Connection
	}
	if s := settingsFromConfig(cfg); s.Listen != "" {
		if _, dup := seen[s.Listen]; dup {
			return fmt.Errorf("listen address %s is also the gateway's own", s.Listen)
		}
	}
	return nil
}

func (p *applyMintPolicy) toConfig() (*config.GitHubAppMintPolicy, error) {
	pol := &config.GitHubAppMintPolicy{}
	if p == nil {
		return pol, nil
	}
	pol.AllowRepos, pol.AllowOwners, pol.DenyOwners = slices.Clone(p.AllowRepos), slices.Clone(p.AllowOwners), slices.Clone(p.DenyOwners)
	pol.Callers, pol.PlaceholderCallers = slices.Clone(p.Callers), slices.Clone(p.PlaceholderCallers)
	pol.PermissionCeiling = maps.Clone(p.PermissionCeiling)
	for _, o := range append(slices.Clone(pol.AllowOwners), pol.DenyOwners...) {
		if _, _, err := mint.ParseRepository(o + "/x"); err != nil {
			return nil, fmt.Errorf("owner %q is not an account login", o)
		}
	}
	if p.MaxTTL != "" {
		d, err := time.ParseDuration(p.MaxTTL)
		if err != nil || d < time.Second || d > mint.MaxTTL || d%time.Second != 0 {
			return nil, fmt.Errorf("max_ttl %q must be whole seconds from 1s to 1h, for example 30m", p.MaxTTL)
		}
		pol.MaxTTL = int(d / time.Second)
	}
	if err := mint.Validate(pol); err != nil {
		return nil, err
	}
	return pol, nil
}

// exportApplyFile describes the managed settings of cfg as an apply file:
// what `gateway apply` would leave in place unchanged.
func exportApplyFile(cfg config.Config) gatewayApplyFile {
	s := settingsFromConfig(cfg)
	f := gatewayApplyFile{SchemaVersion: applySchemaVersion, Listen: s.Listen, AllowSource: s.AllowSource, AllowAnySource: s.AllowAnySource, GitHubMint: s.GitHubMint, ProxyStaticToken: s.ProxyStaticToken}
	for _, name := range slices.Sorted(maps.Keys(cfg.Connections)) {
		cp := cfg.Connections[name]
		hasProxy := cp.Proxy != nil && len(cp.Proxy.GitHub) > 0
		hasPolicy := cp.Mint != nil && cp.Mint.GitHubApp != nil
		if !hasProxy && !hasPolicy {
			continue
		}
		var ac applyConnection
		if hasPolicy {
			p := cp.Mint.GitHubApp
			ap := &applyMintPolicy{
				AllowRepos: p.AllowRepos, AllowOwners: p.AllowOwners, DenyOwners: p.DenyOwners,
				PermissionCeiling: p.PermissionCeiling, Callers: p.Callers, PlaceholderCallers: p.PlaceholderCallers,
			}
			if p.MaxTTL > 0 {
				ap.MaxTTL = (time.Duration(p.MaxTTL) * time.Second).String()
			}
			ac.MintPolicy = ap
		}
		if hasProxy {
			for _, e := range cp.Proxy.GitHub {
				ap := applyProxy{Listen: e.Listen, Host: e.Host, AllowPrivateHost: e.AllowPrivateHost, RepositoryTokensOnly: e.RepositoryTokensOnly, Installations: []applyInstallation{}}
				for _, in := range e.Installations {
					ap.Installations = append(ap.Installations, applyInstallation{Owner: in.Owner, Repositories: in.Repositories, Permissions: in.Permissions, AllowAdminPermissions: in.AllowAdminPermissions})
				}
				ac.Proxies = append(ac.Proxies, ap)
			}
		}
		if f.Connections == nil {
			f.Connections = map[string]applyConnection{}
		}
		f.Connections[name] = ac
	}
	return f
}

// managedLines flattens the settings apply manages into sorted
// "key = value" lines, so two configs compare line by line and the
// difference reads as a list of settings. Lists keyed by an address or an
// owner are keyed by it, not by position, and lists that are sets (sources,
// repositories, callers) are sorted, so the order they were written in is not
// a difference.
func managedLines(cfg config.Config) []string {
	f := exportApplyFile(cfg)
	var lines []string
	set := func(l []string) []string {
		l = slices.Clone(l)
		slices.Sort(l)
		return l
	}
	add := func(k string, v any) {
		b, _ := json.Marshal(v)
		lines = append(lines, k+" = "+string(b))
	}
	if f.Listen != "" {
		add("listen", f.Listen)
	}
	if len(f.AllowSource) > 0 {
		add("allow_source", set(f.AllowSource))
	}
	if f.AllowAnySource {
		add("allow_any_source", true)
	}
	if f.GitHubMint != "" {
		add("github_mint", f.GitHubMint)
	}
	if f.ProxyStaticToken != nil {
		add("proxy_static_token", *f.ProxyStaticToken)
	}
	for _, name := range slices.Sorted(maps.Keys(f.Connections)) {
		ac := f.Connections[name]
		base := "connections." + name
		if p := ac.MintPolicy; p != nil {
			mp := base + ".mint_policy"
			add(mp, "present")
			for k, v := range map[string]any{"allow_repos": p.AllowRepos, "allow_owners": p.AllowOwners, "deny_owners": p.DenyOwners, "callers": p.Callers, "placeholder_callers": p.PlaceholderCallers} {
				if l := v.([]string); len(l) > 0 {
					add(mp+"."+k, set(l))
				}
			}
			for _, k := range slices.Sorted(maps.Keys(p.PermissionCeiling)) {
				add(mp+".permission_ceiling."+k, p.PermissionCeiling[k])
			}
			if p.MaxTTL != "" {
				add(mp+".max_ttl", p.MaxTTL)
			}
		}
		for _, px := range ac.Proxies {
			pk := base + ".proxies[" + px.Listen + "]"
			host := px.Host
			if host == "" {
				host = "github.com"
			}
			add(pk+".host", host)
			if px.AllowPrivateHost {
				add(pk+".allow_private_host", true)
			}
			if px.RepositoryTokensOnly {
				add(pk+".repository_tokens_only", true)
			}
			for _, in := range px.Installations {
				ik := pk + ".installations[" + strings.ToLower(in.Owner) + "]"
				add(ik+".repositories", set(in.Repositories))
				for _, k := range slices.Sorted(maps.Keys(in.Permissions)) {
					add(ik+".permissions."+k, in.Permissions[k])
				}
				if in.AllowAdminPermissions {
					add(ik+".allow_admin_permissions", true)
				}
			}
		}
	}
	slices.Sort(lines)
	return lines
}

// settingsDiff lists the lines only in before ("- ") and only in after ("+ "),
// in key order.
func settingsDiff(before, after []string) []string {
	inBefore, inAfter := map[string]bool{}, map[string]bool{}
	for _, l := range before {
		inBefore[l] = true
	}
	for _, l := range after {
		inAfter[l] = true
	}
	type change struct{ key, line string }
	var out []change
	for _, l := range before {
		if !inAfter[l] {
			out = append(out, change{l, "- " + l})
		}
	}
	for _, l := range after {
		if !inBefore[l] {
			out = append(out, change{l, "+ " + l})
		}
	}
	slices.SortStableFunc(out, func(a, b change) int {
		ka, _, _ := strings.Cut(a.key, " = ")
		kb, _, _ := strings.Cut(b.key, " = ")
		if c := strings.Compare(ka, kb); c != 0 {
			return c
		}
		return strings.Compare(a.line, b.line) // "-" sorts before "+"
	})
	lines := make([]string, 0, len(out))
	for _, c := range out {
		lines = append(lines, c.line)
	}
	return lines
}

func newGatewayApplyCmd() *cobra.Command {
	var (
		file              string
		dryRun, noRestart bool
	)
	cmd := &cobra.Command{
		Use:   "apply",
		Short: "Make the gateway's settings match a desired-state file",
		Long: `Reads one desired-state file (schema_version 1, see docs/gateway-apply.md) and makes the
operator config match it exactly:

  - listen, allow_source, allow_any_source and github_mint (gateway.service);
  - for each connection in the file, its mint.github_app policy and its proxy listeners,
    with exactly the installations, repositories and permissions listed;
  - proxy listeners of connections missing from the file are removed.

Nothing else in the config changes. The command prints the difference, writes the config
atomically, and restarts keylatch-gateway.service when it is active and something changed.
A second run with the same file changes nothing. -f - reads the file from stdin.

Any change to those settings (listen, sources, the mint policy, listeners, installations,
repositories, permissions, allow_private_host) needs a human at a terminal to approve it, and
an AI session is refused. A file that changes nothing is not asked about, and --dry-run never
asks. Approval reads the terminal, so use a file rather than -f - for a change.`,
		Example: `  keylatch gateway status --json   # the "config" member is what is configured today, in the form apply -f takes
  keylatch gateway apply -f gateway.json --dry-run
  keylatch gateway apply -f gateway.json`,
		Args: cobra.NoArgs,
		RunE: func(c *cobra.Command, _ []string) error {
			var data []byte
			var err error
			shown := terminalSafe(file)
			if file == "-" {
				data, err = io.ReadAll(io.LimitReader(c.InOrStdin(), 1<<20))
			} else {
				data, err = os.ReadFile(filepath.Clean(file))
			}
			if err != nil {
				return NewUsageError("gateway apply: read %s: %s", shown, terminalSafe(err.Error()))
			}
			want, err := parseApplyFile(data)
			if err != nil {
				return NewUsageError("gateway apply: %s %s", shown, terminalSafe(err.Error()))
			}
			cfg, path, err := operatorConfigForEdit()
			if err != nil {
				return NewPolicyDeny("gateway apply: the operator config cannot be read: %s", terminalSafe(err.Error()))
			}
			next, err := applyToConfig(cfg, want)
			if err != nil {
				return NewUsageError("gateway apply: %s", terminalSafe(err.Error()))
			}
			w := c.OutOrStdout()
			diff := settingsDiff(managedLines(cfg), managedLines(next))
			if len(diff) == 0 {
				fmt.Fprintln(w, "gateway apply: no changes")
				return nil
			}
			for _, l := range diff {
				fmt.Fprintln(w, terminalSafe(l))
			}
			if dryRun {
				fmt.Fprintf(w, "gateway apply: %d changes (dry run; nothing written)\n", len(diff))
				return nil
			}
			fields := changedSettings(diff)
			if err := authorizeGatewayApply(c.Context(), shown, diff, fields); err != nil {
				return err
			}
			class, err := writeGatewayApply(w, path, cfg, next, len(diff), noRestart)
			if rerr := recordGatewayApplyResult(c.Context(), fields, class, err); rerr != nil {
				if err == nil {
					return unrecordedChange("the gateway settings were changed", rerr)
				}
				logRecordLoss("policy.change", rerr)
			}
			return err
		},
	}
	cmd.Flags().StringVarP(&file, "file", "f", "", "desired-state file (JSON, schema_version 1); - for stdin (required)")
	cmd.Flags().BoolVar(&dryRun, "dry-run", false, "print the difference and change nothing")
	cmd.Flags().BoolVar(&noRestart, "no-restart", false, "write the config but do not restart the service")
	_ = cmd.MarkFlagRequired("file")
	return cmd
}

// maxPromptLines is how many changes the approval prompt lists; the rest are
// counted, and --dry-run shows them all.
const maxPromptLines = 40

// maxAuditFields is how many setting names one audit event carries.
const maxAuditFields = 50

// maxNameLen is the longest setting name an audit event or a message carries.
const maxNameLen = 120

// maxPromptWidth and maxPromptValue bound one line of the approval prompt and
// the value on it.
const (
	maxPromptWidth = 160
	maxPromptValue = 80
)

// terminalSafe escapes what could act on a terminal (escape sequences, line
// breaks, other control and unprintable characters) in a string that came from
// a file or an argument, so showing it cannot rewrite what the person reads.
func terminalSafe(s string) string {
	var b strings.Builder
	for _, r := range s {
		if r == ' ' || unicode.IsPrint(r) {
			b.WriteRune(r)
			continue
		}
		q := strconv.QuoteRuneToASCII(r)
		b.WriteString(q[1 : len(q)-1])
	}
	return b.String()
}

// changedSettings names the settings in diff, without their values, the most
// security-relevant first.
func changedSettings(diff []string) []string {
	keys := make([]string, len(diff))
	for i, l := range diff {
		keys[i], _, _ = strings.Cut(l[len("- "):], " = ")
	}
	keys = sortedUnique(keys)
	slices.SortStableFunc(keys, func(a, b string) int { return settingClass(a) - settingClass(b) })
	return keys
}

// truncate shortens s to at most n characters, ending in an ellipsis.
func truncate(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n-1]) + "…"
}

// namedSettings lists names for a message or an audit event, at most
// maxAuditFields of them, each at most maxNameLen long, and a count of the rest.
// names come most relevant first, so the cap drops the least.
func namedSettings(names []string) string {
	shown := names
	if len(shown) > maxAuditFields {
		shown = shown[:maxAuditFields]
	}
	out := make([]string, len(shown))
	for i, n := range shown {
		out[i] = truncate(n, maxNameLen)
	}
	list := strings.Join(out, ", ")
	if len(names) > len(shown) {
		list += fmt.Sprintf(" and %d more", len(names)-len(shown))
	}
	return list
}

// settingClass ranks a setting by what a change to it can open, lowest first:
// who may reach the gateway, then what a listener or a minted credential may
// reach and do, then the rest.
func settingClass(key string) int {
	switch {
	case key == "allow_any_source":
		return 0
	case key == "allow_source":
		return 1
	case strings.HasSuffix(key, ".allow_private_host"), strings.HasSuffix(key, ".repository_tokens_only"):
		return 2
	case strings.Contains(key, ".permissions.") || strings.Contains(key, ".permission_ceiling."):
		return 3
	case strings.HasSuffix(key, ".allow_admin_permissions"):
		return 4
	case strings.Contains(key, ".installations[") || strings.Contains(key, ".proxies["):
		return 5
	case strings.HasSuffix(key, ".allow_repos") || strings.HasSuffix(key, ".allow_owners") || strings.HasSuffix(key, ".deny_owners"):
		return 6
	case strings.HasSuffix(key, ".callers") || strings.HasSuffix(key, ".placeholder_callers"):
		return 7
	case key == "github_mint" || key == "listen" || key == "proxy_static_token" || strings.HasSuffix(key, ".mint_policy"):
		return 8
	}
	return 9
}

// lineRank orders a diff line for the approval prompt. An added or changed
// value comes before a removed one, because it is the one that can widen
// access; removing a deny rule widens too. Within a direction, settingClass
// decides.
func lineRank(line string) int {
	key, _, _ := strings.Cut(line[len("- "):], " = ")
	narrowing := line[0] == '-' && !strings.HasSuffix(key, ".deny_owners")
	rank := settingClass(key)
	if narrowing {
		rank += 100
	}
	return rank
}

var (
	indexInKey      = regexp.MustCompile(`\[[^\]]*\]`)
	mapEntryInKey   = regexp.MustCompile(`\.(permissions|permission_ceiling)\..*$`)
	connectionInKey = regexp.MustCompile(`^connections\.[^.]+\.`)
)

// hiddenSummary says what the lines left out of the prompt are: a count per
// kind of setting and direction, in the order the lines were ranked.
func hiddenSummary(hidden []string) string {
	var order []string
	counts := map[string]int{}
	for _, l := range hidden {
		key, _, _ := strings.Cut(l[len("- "):], " = ")
		key = connectionInKey.ReplaceAllString(key, "")
		key = mapEntryInKey.ReplaceAllString(key, ".$1")
		key = indexInKey.ReplaceAllString(key, "[]")
		name := fmt.Sprintf("%s (%c)", truncate(key, maxNameLen), l[0])
		if counts[name] == 0 {
			order = append(order, name)
		}
		counts[name]++
	}
	parts := make([]string, len(order))
	for i, n := range order {
		parts[i] = fmt.Sprintf("%d × %s", counts[n], n)
	}
	return strings.Join(parts, ", ")
}

// promptLine is one diff line made safe and short enough for the prompt: the
// value at most maxPromptValue and the whole line at most maxPromptWidth.
func promptLine(l string) string {
	key, val, ok := strings.Cut(terminalSafe(l), " = ")
	if ok {
		key += " = " + truncate(val, maxPromptValue)
	}
	return truncate(key, maxPromptWidth)
}

// promptSummary is what the human approves: the changes, those that can widen
// access first, at most maxPromptLines of them, and a summary of what is left out.
func promptSummary(file string, diff []string) string {
	lines := slices.Clone(diff)
	slices.SortStableFunc(lines, func(a, b string) int { return lineRank(a) - lineRank(b) })
	var hidden []string
	if len(lines) > maxPromptLines {
		hidden = lines[maxPromptLines:]
		lines = lines[:maxPromptLines]
	}
	for i, l := range lines {
		lines[i] = promptLine(l)
	}
	out := "Apply gateway settings from " + file + ":\n" + strings.Join(lines, "\n")
	if len(hidden) > 0 {
		out += fmt.Sprintf("\n... and %d more (hidden: %s); run it with --dry-run to see them all", len(hidden), terminalSafe(hiddenSummary(hidden)))
	}
	return out
}

// shellArg quotes s for a POSIX shell when it needs it.
func shellArg(s string) string {
	if shellSafeArg.MatchString(s) {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

var shellSafeArg = regexp.MustCompile(`^[A-Za-z0-9_./:@%+=,-]+$`)

// authorizeGatewayApply decides whether the non-empty change in diff may be
// written. Every setting apply manages decides who may reach a credential or
// what one may do, so a change needs a human at the terminal; an agent session
// is turned away without being asked. file is already safe to show. Every
// decision is audited, with the names of the settings and never their values,
// and an approval is on record before this returns: if the log cannot take it,
// the change is refused.
func authorizeGatewayApply(ctx context.Context, file string, diff, fields []string) error {
	event := func(outcome audit.Outcome, change, decision string) audit.Event {
		return audit.Event{Action: audit.ActionPolicyChange, Outcome: outcome, Extra: map[string]any{
			"change": change, "reason": decision, "caller_kind": callerKindOfProcess(), "after": namedSettings(fields),
		}}
	}
	if llmcontext.IsLLMSession(llmcontext.DefaultLookup) {
		RecordPresenceRefusal(ctx, presence.ActionGatewayApply)
		recordEvent(ctx, event(audit.OutcomeDenied, "gateway.apply", "ai_session"))
		return NewSecurityBlock("gateway apply changes settings that decide who may reach a credential (%s), which an AI session cannot do. Review it with `keylatch gateway apply -f %s --dry-run`, then run `keylatch gateway apply -f %s` yourself in a terminal.",
			terminalSafe(namedSettings(fields)), shellArg(file), shellArg(file))
	}
	if _, err := requirePresence(ctx, presence.ActionGatewayApply, "%s", promptSummary(file, diff)); err != nil {
		recordEvent(ctx, event(audit.OutcomeDenied, "gateway.apply", "no_presence"))
		return err
	}
	if err := recordEventStrict(ctx, event(audit.OutcomeOK, "gateway.apply", "granted")); err != nil {
		return NewInternalError("gateway apply: the approval cannot be recorded in the audit log, so nothing was changed: %v", err)
	}
	return nil
}

// writeGatewayApply saves next and restarts the gateway. It first reads the
// config again: the approval may have taken minutes, and a config that changed
// meanwhile must not be overwritten from the copy the diff was made on. A
// failure comes with its class for the audit log.
func writeGatewayApply(w io.Writer, path string, cfg, next config.Config, changes int, noRestart bool) (class string, err error) {
	now, _, err := operatorConfigForEdit()
	if err != nil {
		return "config_unreadable", NewPolicyDeny("gateway apply: the operator config cannot be read again after approval, so nothing was written: %s", terminalSafe(err.Error()))
	}
	if !reflect.DeepEqual(now, cfg) {
		return "config_changed", NewPolicyDeny("gateway apply: the operator config changed while the change waited for approval, so nothing was written. Run the command again to see the new difference.")
	}
	newHosts := !slices.Equal(sortedUnique(configuredProxyHosts(cfg)), sortedUnique(configuredProxyHosts(next)))
	if err := config.Save(path, next); err != nil {
		return "write_failed", fmt.Errorf("gateway apply: %s", terminalSafe(err.Error()))
	}
	fmt.Fprintf(w, "gateway apply: %d changes written to %s\n", changes, path)
	if newHosts {
		fmt.Fprintln(w, "gateway apply: the proxy hosts changed; the proxy CA is constrained to them, so remove proxy-ca.pem and proxy-ca.key in the gateway directory and re-trust the new CA in guests if `keylatch gateway status` reports a mismatch")
	}
	if noRestart {
		fmt.Fprintln(w, "gateway apply: not restarted (--no-restart); "+restartHint)
		return "", nil
	}
	if err := restartGatewayIfActive(w); err != nil {
		return "restart_failed (config written)", errors.New(terminalSafe(err.Error()))
	}
	return "", nil
}

// recordGatewayApplyResult records how an approved change ended: applied, or
// failed with its class, never a value.
func recordGatewayApplyResult(ctx context.Context, fields []string, class string, err error) error {
	outcome, result := audit.OutcomeOK, "applied"
	if err != nil {
		outcome, result = audit.OutcomeError, "failed: "+class
	}
	return recordEventStrict(ctx, audit.Event{Action: audit.ActionPolicyChange, Outcome: outcome, Extra: map[string]any{
		"change": "gateway.apply.result", "reason": result, "caller_kind": callerKindOfProcess(), "after": namedSettings(fields),
	}})
}

func sortedUnique(in []string) []string {
	out := slices.Clone(in)
	slices.Sort(out)
	return slices.Compact(out)
}

// restartGatewayIfActive restarts the systemd unit when it runs: the gateway
// reads its settings at start, so a running one needs a restart, and one that
// is stopped picks them up when it starts.
func restartGatewayIfActive(w io.Writer) error {
	unitDir, err := systemdUserUnitDir()
	if err != nil {
		return err
	}
	if _, err := os.Stat(filepath.Join(unitDir, systemdUnitName)); err != nil {
		fmt.Fprintln(w, "gateway apply: no systemd unit installed; restart a running `keylatch gateway up` to apply")
		return nil
	}
	out, _ := systemctlRunFunc("is-active", systemdUnitName)
	if strings.TrimSpace(string(out)) != "active" {
		fmt.Fprintln(w, "gateway apply: "+systemdUnitName+" is not running; the settings apply when it starts")
		return nil
	}
	if out, err := systemctlRunFunc("restart", systemdUnitName); err != nil {
		return fmt.Errorf("gateway apply: the config is written but systemctl restart failed: %v: %s", err, strings.TrimSpace(string(out)))
	}
	fmt.Fprintln(w, "gateway apply: restarted "+systemdUnitName)
	return nil
}
