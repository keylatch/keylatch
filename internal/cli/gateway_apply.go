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
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/santhosh-tekuri/jsonschema/v5"
	"github.com/spf13/cobra"

	"github.com/keylatch/keylatch/internal/audit"
	"github.com/keylatch/keylatch/internal/config"
	"github.com/keylatch/keylatch/internal/llmcontext"
	"github.com/keylatch/keylatch/internal/policy/mint"
	"github.com/keylatch/keylatch/internal/presence"
	"github.com/keylatch/keylatch/schemas"
)

// applySchemaVersion is the schema_version `gateway apply` reads and
// `gateway config export` writes.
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
	Listen           string              `json:"listen"`
	Host             string              `json:"host,omitempty"`
	AllowPrivateHost bool                `json:"allow_private_host,omitempty"`
	Installations    []applyInstallation `json:"installations"`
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
			e := config.GitHubProxyPolicy{Listen: p.Listen, Host: p.Host, AllowPrivateHost: p.AllowPrivateHost}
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
				ap := applyProxy{Listen: e.Listen, Host: e.Host, AllowPrivateHost: e.AllowPrivateHost, Installations: []applyInstallation{}}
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

A change to any of those settings except listen (sources, the mint policy, listeners,
installations, repositories, permissions, allow_private_host) needs a human at a terminal to
approve it, and an AI session is refused. A file that changes none of them, or changes nothing,
is written without asking, and --dry-run never asks. Approval reads the terminal, so use a file
rather than -f - for such a change.`,
		Example: `  keylatch gateway status --json   # the "config" member is what is configured today, in the form apply -f takes
  keylatch gateway apply -f gateway.json --dry-run
  keylatch gateway apply -f gateway.json`,
		Args: cobra.NoArgs,
		RunE: func(c *cobra.Command, _ []string) error {
			var data []byte
			var err error
			if file == "-" {
				data, err = io.ReadAll(io.LimitReader(c.InOrStdin(), 1<<20))
			} else {
				data, err = os.ReadFile(filepath.Clean(file))
			}
			if err != nil {
				return NewUsageError("gateway apply: read %s: %v", file, err)
			}
			want, err := parseApplyFile(data)
			if err != nil {
				return NewUsageError("gateway apply: %s %v", file, err)
			}
			cfg, path, err := operatorConfigForEdit()
			if err != nil {
				return NewPolicyDeny("gateway apply: the operator config cannot be read: %v", err)
			}
			next, err := applyToConfig(cfg, want)
			if err != nil {
				return NewUsageError("gateway apply: %v", err)
			}
			w := c.OutOrStdout()
			diff := settingsDiff(managedLines(cfg), managedLines(next))
			if len(diff) == 0 {
				fmt.Fprintln(w, "gateway apply: no changes")
				return nil
			}
			for _, l := range diff {
				fmt.Fprintln(w, l)
			}
			if dryRun {
				fmt.Fprintf(w, "gateway apply: %d changes (dry run; nothing written)\n", len(diff))
				return nil
			}
			if err := authorizeGatewayApply(c.Context(), file, diff); err != nil {
				return err
			}
			newHosts := !slices.Equal(sortedUnique(configuredProxyHosts(cfg)), sortedUnique(configuredProxyHosts(next)))
			if err := config.Save(path, next); err != nil {
				return fmt.Errorf("gateway apply: %w", err)
			}
			fmt.Fprintf(w, "gateway apply: %d changes written to %s\n", len(diff), path)
			if newHosts {
				fmt.Fprintln(w, "gateway apply: the proxy hosts changed; the proxy CA is constrained to them, so remove proxy-ca.pem and proxy-ca.key in the gateway directory and re-trust the new CA in guests if `keylatch gateway status` reports a mismatch")
			}
			if noRestart {
				fmt.Fprintln(w, "gateway apply: not restarted (--no-restart); "+restartHint)
				return nil
			}
			return restartGatewayIfActive(w)
		},
	}
	cmd.Flags().StringVarP(&file, "file", "f", "", "desired-state file (JSON, schema_version 1); - for stdin (required)")
	cmd.Flags().BoolVar(&dryRun, "dry-run", false, "print the difference and change nothing")
	cmd.Flags().BoolVar(&noRestart, "no-restart", false, "write the config but do not restart the service")
	_ = cmd.MarkFlagRequired("file")
	return cmd
}

// credentialFields names the settings in diff that decide who may reach a
// credential, and what a minted credential may do: everything apply manages
// except the gateway's own listen address. The names carry no values.
func credentialFields(diff []string) []string {
	var keys []string
	for _, l := range diff {
		key, _, _ := strings.Cut(l[len("- "):], " = ")
		if key != "listen" {
			keys = append(keys, key)
		}
	}
	return sortedUnique(keys)
}

// authorizeGatewayApply decides whether the change in diff may be written. A
// change to a credential-bearing setting needs a human at the terminal; an
// agent session is turned away without being asked. Every decision is audited,
// with the names of the settings and never their values.
func authorizeGatewayApply(ctx context.Context, file string, diff []string) error {
	fields := credentialFields(diff)
	record := func(outcome audit.Outcome, decision string) {
		extra := map[string]any{"change": "gateway.apply", "reason": decision, "caller_kind": callerKindOfProcess()}
		if len(fields) > 0 {
			extra["after"] = strings.Join(fields, ", ")
		}
		recordEvent(ctx, audit.Event{Action: audit.ActionPolicyChange, Outcome: outcome, Extra: extra})
	}
	if len(fields) == 0 {
		record(audit.OutcomeOK, "not_needed")
		return nil
	}
	env := llmcontext.DefaultLookup
	if llmcontext.IsLLMSession(env) {
		RecordPresenceRefusal(ctx, presence.ActionGatewayApply)
		record(audit.OutcomeDenied, "ai_session")
		return NewSecurityBlock("gateway apply changes settings that decide who may reach a credential (%s), which an AI session cannot do. Review it with `keylatch gateway apply -f %s --dry-run`, then run `keylatch gateway apply -f %s` yourself in a terminal.",
			strings.Join(fields, ", "), file, file)
	}
	quoted := make([]string, len(diff))
	for i, l := range diff {
		quoted[i] = strconv.Quote(l)
	}
	if _, err := requirePresence(ctx, presence.ActionGatewayApply, "Apply gateway settings from %s:\n%s", file, strings.Join(quoted, "\n")); err != nil {
		record(audit.OutcomeDenied, "no_presence")
		return err
	}
	record(audit.OutcomeOK, "granted")
	return nil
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

func newGatewayConfigExportCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "export",
		Short: "Print the current settings as a `gateway apply` file",
		Args:  cobra.NoArgs,
		RunE: func(c *cobra.Command, _ []string) error {
			cfg, err := operatorConfig()
			if err != nil {
				return NewPolicyDeny("gateway config export: the operator config cannot be read: %v", err)
			}
			b, err := json.MarshalIndent(exportApplyFile(cfg), "", "  ")
			if err != nil {
				return err
			}
			_, err = c.OutOrStdout().Write(append(b, '\n'))
			return err
		},
	}
}
