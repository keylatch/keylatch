// Package specgen turns the APIs.guru OpenAPI directory into app-catalog
// entries. An entry presets a secret that is sent to exactly its hosts, so the
// generator skips anything ambiguous and reports why.
package specgen

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"sync"
	"unicode/utf8"

	"github.com/keylatch/keylatch/internal/customsecret"
	"golang.org/x/net/publicsuffix"
)

const (
	maxHosts    = 8
	concurrency = 8
)

// Entry is one generated catalog line; field order is the file format.
type Entry struct {
	App      string                 `json:"app"`
	Name     string                 `json:"name"`
	Category string                 `json:"category"`
	Hosts    []string               `json:"hosts"`
	Inject   customsecret.Injection `json:"inject"`
	KeyURL   string                 `json:"key_url"`
	Source   string                 `json:"source"`
	Verified bool                   `json:"verified"`
}

// Row is one report line: a provider and what happened to it.
type Row struct {
	Provider string
	Status   string
	Reason   string
}

// Fetcher returns the spec document for an index key.
type Fetcher func(ctx context.Context, key, specURL string) ([]byte, error)

type indexInfo struct {
	Title      string          `json:"title"`
	Contact    urlHolder       `json:"contact"`
	Provider   string          `json:"x-providerName"`
	Categories []string        `json:"x-apisguru-categories"`
	Origin     json.RawMessage `json:"x-origin"`
}

type indexVersion struct {
	SwaggerURL   string    `json:"swaggerUrl"`
	Info         indexInfo `json:"info"`
	ExternalDocs urlHolder `json:"externalDocs"`
}

type indexAPI struct {
	Preferred string                  `json:"preferred"`
	Versions  map[string]indexVersion `json:"versions"`
}

var excludedDomains = map[string]bool{
	"googleapis.com": true, "azure.com": true, "amazonaws.com": true, "microsoft.com": true, "windows.net": true,
}

var categoryMap = []struct {
	cat  string
	from []string
}{
	{"ai", []string{"machine_learning"}},
	{"analytics", []string{"analytics"}},
	{"communication", []string{"messaging", "telecom"}},
	{"email", []string{"email"}},
	{"marketing", []string{"marketing"}},
	{"ecommerce", []string{"ecommerce"}},
	{"finance", []string{"financial", "payment"}},
	{"crm", []string{"customer_relation"}},
	{"support", []string{"support"}},
	{"work-management", []string{"collaboration", "project_management"}},
	{"developer-tools", []string{"developer_tools", "hosting", "cloud", "backend", "tools"}},
	{"observability", []string{"monitoring"}},
	{"security", []string{"security"}},
	{"location", []string{"location", "transport"}},
	{"media", []string{"media", "entertainment"}},
	{"social", []string{"social"}},
	{"education", []string{"education"}},
	{"documents", []string{"storage", "text"}},
}

var (
	categoryRe = regexp.MustCompile(`^[a-z][a-z0-9-]{0,31}$`)
	idCleanRe  = regexp.MustCompile(`[^a-z0-9-]`)
)

type providerSpec struct {
	key string
	ver indexVersion
	res specResult
}

type provider struct {
	name   string
	domain string
	specs  []*providerSpec
}

type candidate struct {
	provider string
	label    string
	suffix   string
	detail   string
	entry    Entry
}

// Run builds entries from the index document. Specs are fetched concurrently.
func Run(ctx context.Context, index []byte, fetch Fetcher, skip map[string]bool) ([]Entry, []Row, error) {
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(index, &raw); err != nil {
		return nil, nil, fmt.Errorf("index: %w", err)
	}

	providers := map[string]*provider{}
	rejected := map[string]string{}
	keys := make([]string, 0, len(raw))
	for k := range raw {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	for _, key := range keys {
		var api indexAPI
		name, _, _ := strings.Cut(key, ":")
		if err := json.Unmarshal(raw[key], &api); err != nil {
			rejected[name] = "bad-index-entry"
			continue
		}
		ver, ok := api.Versions[api.Preferred]
		if !ok {
			rejected[name] = "no-spec"
			continue
		}
		if ver.Info.Provider != "" {
			name = ver.Info.Provider
		}
		if _, bad := rejected[name]; bad {
			continue
		}
		p := providers[name]
		if p == nil {
			p = &provider{name: name}
			if reason := checkProvider(p); reason != "" {
				rejected[name] = reason
				continue
			}
			providers[name] = p
		}
		p.specs = append(p.specs, &providerSpec{key: key, ver: ver})
	}

	var work []*providerSpec
	for _, p := range providers {
		work = append(work, p.specs...)
	}
	domains := map[*providerSpec]string{}
	for _, p := range providers {
		for _, s := range p.specs {
			domains[s] = p.domain
		}
	}
	runWorkers(ctx, work, func(s *providerSpec) {
		s.res = fetchAndAnalyze(ctx, s, domains[s], fetch)
	})
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}

	names := make([]string, 0, len(providers))
	for n := range providers {
		names = append(names, n)
	}
	sort.Strings(names)

	var rows []Row
	var cands []candidate
	for _, n := range names {
		c, reason := buildCandidate(providers[n])
		if reason != "" {
			rows = append(rows, Row{Provider: n, Status: "skipped", Reason: reason})
			continue
		}
		cands = append(cands, c)
	}
	var entries []Entry
	claimed := map[string]bool{}
	for _, c := range cands {
		id := c.entry.App
		if claimed[id] {
			id += "-" + strings.ReplaceAll(c.suffix, ".", "-")
		}
		if reason := finalizeEntry(&c, id, claimed, skip); reason != "" {
			rows = append(rows, Row{Provider: c.provider, Status: "skipped", Reason: reason})
			continue
		}
		claimed[c.entry.App] = true
		entries = append(entries, c.entry)
		rows = append(rows, Row{Provider: c.provider, Status: "emitted", Reason: c.detail})
	}
	for n, r := range rejected {
		if providers[n] == nil {
			rows = append(rows, Row{Provider: n, Status: "skipped", Reason: r})
		}
	}
	sort.Slice(rows, func(i, j int) bool { return rows[i].Provider < rows[j].Provider })
	sort.Slice(entries, func(i, j int) bool { return entries[i].App < entries[j].App })
	return entries, rows, nil
}

func checkProvider(p *provider) string {
	host, err := customsecret.NormalizeHost(p.name)
	if err != nil || host != p.name {
		return "bad-provider"
	}
	d, ok := registrableDomain(host)
	if !ok {
		return "bad-provider"
	}
	if excludedDomains[d] {
		return "excluded-provider"
	}
	p.domain = d
	return ""
}

func runWorkers(ctx context.Context, work []*providerSpec, fn func(*providerSpec)) {
	ch := make(chan *providerSpec)
	var wg sync.WaitGroup
	for i := 0; i < concurrency; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for s := range ch {
				fn(s)
			}
		}()
	}
	for _, s := range work {
		if ctx.Err() != nil {
			break
		}
		ch <- s
	}
	close(ch)
	wg.Wait()
}

func fetchAndAnalyze(ctx context.Context, s *providerSpec, domain string, fetch Fetcher) specResult {
	res := specResult{key: s.key, swaggerURL: s.ver.SwaggerURL}
	if !httpsURL(s.ver.SwaggerURL) {
		res.reason = "bad-spec-url"
		return res
	}
	data, err := fetch(ctx, s.key, s.ver.SwaggerURL)
	if err != nil {
		res.reason = "spec-unavailable"
		return res
	}
	hosts, in, keyURLs, reason := analyzeSpec(data, domain)
	res.hosts, res.inject, res.reason = hosts, in, reason
	res.keyURLs = append(keyURLs, s.ver.ExternalDocs.URL, s.ver.Info.Contact.URL)
	res.keyURLs = append(res.keyURLs, originURLs(s.ver.Info.Origin)...)
	return res
}

func httpsURL(raw string) bool {
	u, err := url.Parse(raw)
	return err == nil && u.Scheme == "https" && u.Hostname() != "" && u.User == nil
}

// buildCandidate merges a provider's usable specs into one entry.
func buildCandidate(p *provider) (candidate, string) {
	var usable []*providerSpec
	reasonCount := map[string]int{}
	for _, s := range p.specs {
		if s.res.reason == "" {
			usable = append(usable, s)
		} else {
			reasonCount[s.res.reason]++
		}
	}
	if len(usable) == 0 {
		return candidate{}, topReason(reasonCount)
	}
	sort.Slice(usable, func(i, j int) bool { return usable[i].key < usable[j].key })

	in := usable[0].res.inject
	freq := map[string]int{}
	for _, s := range usable {
		if s.res.inject != in {
			return candidate{}, "services-disagree"
		}
		for _, h := range s.res.hosts {
			freq[h]++
		}
	}
	if len(freq) > maxHosts {
		return candidate{}, "too-many-hosts"
	}
	hosts := make([]string, 0, len(freq))
	for h := range freq {
		hosts = append(hosts, h)
	}
	sort.Slice(hosts, func(i, j int) bool {
		if freq[hosts[i]] != freq[hosts[j]] {
			return freq[hosts[i]] > freq[hosts[j]]
		}
		return hosts[i] < hosts[j]
	})
	sort.Strings(hosts[1:])

	suffix, _ := publicsuffix.PublicSuffix(p.domain)
	label := idCleanRe.ReplaceAllString(strings.ToLower(strings.TrimSuffix(p.domain, "."+suffix)), "-")
	if err := customsecret.ValidateName(label); err != nil {
		return candidate{}, "bad-id"
	}

	src := usable[0]
	e := Entry{
		App:      label,
		Name:     displayName(p, label),
		Category: category(usable),
		Hosts:    hosts,
		Inject:   in,
		KeyURL:   keyURL(src.res.keyURLs, p.domain),
		Source:   src.res.swaggerURL,
	}
	detail := ""
	if len(usable) != len(p.specs) {
		detail = fmt.Sprintf("%d of %d specs usable", len(usable), len(p.specs))
	}
	return candidate{provider: p.name, label: label, suffix: suffix, detail: detail, entry: e}, ""
}

func topReason(counts map[string]int) string {
	best, n := "", 0
	for r, c := range counts {
		if c > n || (c == n && r < best) {
			best, n = r, c
		}
	}
	return best
}

// finalizeEntry assigns the id, applies the skip list and validates the whole entry.
func finalizeEntry(c *candidate, id string, claimed, skip map[string]bool) string {
	if customsecret.ValidateName(id) != nil {
		return "bad-id"
	}
	if claimed[id] {
		return "id-collision"
	}
	if skip[id] {
		return "already-covered"
	}
	c.entry.App = id
	s := customsecret.Secret{Name: id, Hosts: c.entry.Hosts, Injection: c.entry.Inject}
	if err := s.Normalize(); err != nil || len(s.Hosts) != len(c.entry.Hosts) {
		return "invalid-entry"
	}
	if !categoryRe.MatchString(c.entry.Category) || !httpsURL(c.entry.KeyURL) || !httpsURL(c.entry.Source) {
		return "invalid-entry"
	}
	return ""
}

func displayNameFromLabel(label string) string {
	if label == "" {
		return label
	}
	r, n := utf8.DecodeRuneInString(label)
	return strings.ToUpper(string(r)) + label[n:]
}

func displayName(p *provider, label string) string {
	if len(p.specs) == 1 {
		t := strings.TrimSpace(p.specs[0].ver.Info.Title)
		for _, suf := range []string{" REST API", " API", " Api"} {
			if strings.HasSuffix(t, suf) {
				t = strings.TrimSpace(strings.TrimSuffix(t, suf))
				break
			}
		}
		if t != "" && len(t) <= 64 && !hasControl(t) {
			return t
		}
	}
	return displayNameFromLabel(label)
}

func hasControl(s string) bool {
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return true
		}
	}
	return false
}

func category(specs []*providerSpec) string {
	have := map[string]bool{}
	for _, s := range specs {
		for _, c := range s.ver.Info.Categories {
			have[c] = true
		}
	}
	for _, m := range categoryMap {
		for _, f := range m.from {
			if have[f] {
				return m.cat
			}
		}
	}
	return "data"
}

func keyURL(candidates []string, domain string) string {
	for _, raw := range candidates {
		if !httpsURL(raw) {
			continue
		}
		u, _ := url.Parse(raw)
		if d, ok := registrableDomain(u.Hostname()); ok && d == domain {
			return raw
		}
	}
	return "https://" + domain + "/"
}

// WriteCategory encodes entries as JSON Lines.
func WriteCategory(w io.Writer, entries []Entry) error {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	for _, e := range entries {
		if err := enc.Encode(e); err != nil {
			return err
		}
	}
	_, err := w.Write(buf.Bytes())
	return err
}

// WriteReport writes the provider report as TSV.
func WriteReport(w io.Writer, rows []Row) error {
	var b strings.Builder
	for _, r := range rows {
		b.WriteString(r.Provider + "\t" + r.Status + "\t" + r.Reason + "\n")
	}
	_, err := io.WriteString(w, b.String())
	return err
}
