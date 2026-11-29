package specgen

import (
	"encoding/json"
	"net/url"
	"regexp"
	"strings"

	"github.com/keylatch/keylatch/internal/customsecret"
	"golang.org/x/net/publicsuffix"
)

type secScheme struct {
	Type        string `json:"type"`
	In          string `json:"in"`
	Name        string `json:"name"`
	Scheme      string `json:"scheme"`
	Description string `json:"description"`
}

type urlHolder struct {
	URL string `json:"url"`
}

type spec struct {
	Swagger             string               `json:"swagger"`
	OpenAPI             string               `json:"openapi"`
	Host                string               `json:"host"`
	Schemes             []string             `json:"schemes"`
	Servers             []urlHolder          `json:"servers"`
	SecurityDefinitions map[string]secScheme `json:"securityDefinitions"`
	Components          struct {
		SecuritySchemes map[string]secScheme `json:"securitySchemes"`
	} `json:"components"`
	Security     []map[string][]string `json:"security"`
	ExternalDocs urlHolder             `json:"externalDocs"`
	Info         struct {
		Contact urlHolder       `json:"contact"`
		Origin  json.RawMessage `json:"x-origin"`
	} `json:"info"`
	Paths map[string]json.RawMessage `json:"paths"`
}

// specResult is what one spec contributes to its provider.
type specResult struct {
	key        string
	swaggerURL string
	hosts      []string
	inject     customsecret.Injection
	keyURLs    []string
	reason     string
}

var nonProdTokens = map[string]bool{
	"sandbox": true, "staging": true, "stage": true, "test": true, "dev": true, "demo": true, "mock": true,
	"example": true, "localhost": true, "uat": true, "qa": true, "preprod": true, "beta": true,
}

var (
	bearerHintRe = regexp.MustCompile(`(?i)bearer`)
	tokenHintRe  = regexp.MustCompile(`(?i)(authorization:\s*token\b|\btoken\s*<)`)
)

func registrableDomain(host string) (string, bool) {
	d, err := publicsuffix.EffectiveTLDPlusOne(host)
	return d, err == nil
}

func nonProduction(host, registrable string) bool {
	prefix := strings.TrimSuffix(host, registrable)
	for _, label := range strings.Split(prefix, ".") {
		for _, tok := range strings.Split(label, "-") {
			if nonProdTokens[tok] {
				return true
			}
		}
	}
	return false
}

// acceptHost applies the host rules to one raw host; ok is false when it must be dropped.
func acceptHost(host, providerDomain string) bool {
	n, err := customsecret.NormalizeHost(host)
	if err != nil || n != host {
		return false
	}
	d, ok := registrableDomain(host)
	if !ok || d != providerDomain {
		return false
	}
	return !nonProduction(host, d)
}

func specHosts(s *spec, providerDomain string) ([]string, string) {
	var raw []string
	switch {
	case strings.HasPrefix(s.Swagger, "2"):
		https := false
		for _, sc := range s.Schemes {
			if strings.EqualFold(sc, "https") {
				https = true
			}
		}
		if !https {
			return nil, "no-https"
		}
		raw = []string{s.Host}
	case strings.HasPrefix(s.OpenAPI, "3"):
		for _, sv := range s.Servers {
			if h, ok := serverHost(sv.URL); ok {
				raw = append(raw, h)
			}
		}
	default:
		return nil, "bad-spec"
	}
	var hosts []string
	seen := map[string]bool{}
	for _, h := range raw {
		if !seen[h] && acceptHost(h, providerDomain) {
			seen[h] = true
			hosts = append(hosts, h)
		}
	}
	if len(hosts) == 0 {
		return nil, "no-fixed-host"
	}
	return hosts, ""
}

func serverHost(raw string) (string, bool) {
	if !strings.HasPrefix(strings.ToLower(raw), "https://") || strings.ContainsAny(raw, "{}") {
		return "", false
	}
	u, err := url.Parse(raw)
	if err != nil || u.User != nil || u.Port() != "" || u.Hostname() == "" {
		return "", false
	}
	return u.Hostname(), true
}

// schemeInjection returns the injection a scheme describes; reason is set when it is not usable.
func schemeInjection(sc secScheme) (customsecret.Injection, string) {
	switch strings.ToLower(sc.Type) {
	case "apikey":
		switch strings.ToLower(sc.In) {
		case "query":
			return validInjection(customsecret.Injection{Kind: customsecret.InjectQuery, Name: sc.Name})
		case "header":
			format := customsecret.ValuePlaceholder
			if strings.EqualFold(sc.Name, "authorization") {
				switch {
				case bearerHintRe.MatchString(sc.Description):
					format = "Bearer " + customsecret.ValuePlaceholder
				case tokenHintRe.MatchString(sc.Description):
					format = "Token " + customsecret.ValuePlaceholder
				default:
					return customsecret.Injection{}, "authorization-format-unknown"
				}
			}
			return validInjection(customsecret.Injection{Kind: customsecret.InjectHeader, Name: sc.Name, Format: format})
		}
	case "http":
		if strings.EqualFold(sc.Scheme, "bearer") {
			return validInjection(customsecret.Injection{Kind: customsecret.InjectHeader, Name: "Authorization", Format: "Bearer " + customsecret.ValuePlaceholder})
		}
	}
	return customsecret.Injection{}, "oauth-or-basic-only"
}

func validInjection(in customsecret.Injection) (customsecret.Injection, string) {
	s := customsecret.Secret{Name: "probe", Hosts: []string{"example.com"}, Injection: in}
	if s.Normalize() != nil {
		return customsecret.Injection{}, "invalid-injection"
	}
	return in, ""
}

func (s *spec) schemes() map[string]secScheme {
	if len(s.SecurityDefinitions) > 0 {
		return s.SecurityDefinitions
	}
	return s.Components.SecuritySchemes
}

// needsTwoSchemes reports whether any operation requires two schemes together.
func (s *spec) needsTwoSchemes() bool {
	for _, item := range s.Paths {
		var ops map[string]json.RawMessage
		if json.Unmarshal(item, &ops) != nil {
			continue
		}
		for _, op := range ops {
			var o struct {
				Security []map[string][]string `json:"security"`
			}
			if json.Unmarshal(op, &o) != nil {
				continue
			}
			for _, req := range o.Security {
				if len(req) >= 2 {
					return true
				}
			}
		}
	}
	return false
}

func specAuth(s *spec) (customsecret.Injection, string) {
	schemes := s.schemes()
	if len(schemes) == 0 {
		return customsecret.Injection{}, "no-auth-declared"
	}
	var options []customsecret.Injection
	add := func(in customsecret.Injection) {
		for _, o := range options {
			if o == in {
				return
			}
		}
		options = append(options, in)
	}
	multi := false
	firstReason := ""
	note := func(r string) {
		if firstReason == "" || r != "oauth-or-basic-only" {
			firstReason = r
		}
	}

	if len(s.Security) > 0 {
		for _, req := range s.Security {
			switch len(req) {
			case 0:
			case 1:
				for name := range req {
					sc, defined := schemes[name]
					if !defined {
						note("oauth-or-basic-only")
						continue
					}
					if in, r := schemeInjection(sc); r == "" {
						add(in)
					} else {
						note(r)
					}
				}
			default:
				multi = true
			}
		}
		if len(options) == 0 {
			switch {
			case multi:
				return customsecret.Injection{}, "multi-credential"
			case firstReason != "":
				return customsecret.Injection{}, firstReason
			}
			return customsecret.Injection{}, "no-auth-declared"
		}
	} else {
		for _, sc := range schemes {
			if in, r := schemeInjection(sc); r == "" {
				add(in)
			} else {
				note(r)
			}
		}
		if len(options) == 0 {
			if firstReason == "" {
				firstReason = "oauth-or-basic-only"
			}
			return customsecret.Injection{}, firstReason
		}
		if len(options) > 1 {
			return customsecret.Injection{}, "ambiguous-auth"
		}
		if s.needsTwoSchemes() {
			return customsecret.Injection{}, "multi-credential"
		}
	}

	var headers []customsecret.Injection
	for _, o := range options {
		if o.Kind == customsecret.InjectHeader {
			headers = append(headers, o)
		}
	}
	if len(headers) > 0 {
		options = headers
	}
	if len(options) > 1 {
		return customsecret.Injection{}, "ambiguous-auth"
	}
	return options[0], ""
}

func originURLs(raw json.RawMessage) []string {
	var list []urlHolder
	if json.Unmarshal(raw, &list) != nil {
		return nil
	}
	out := make([]string, 0, len(list))
	for _, h := range list {
		out = append(out, h.URL)
	}
	return out
}

func analyzeSpec(data []byte, providerDomain string) (hosts []string, in customsecret.Injection, keyURLs []string, reason string) {
	var s spec
	if err := json.Unmarshal(data, &s); err != nil {
		return nil, in, nil, "bad-spec"
	}
	hosts, reason = specHosts(&s, providerDomain)
	if reason != "" {
		return nil, in, nil, reason
	}
	in, reason = specAuth(&s)
	if reason != "" {
		return nil, in, nil, reason
	}
	keyURLs = append(keyURLs, s.ExternalDocs.URL, s.Info.Contact.URL)
	keyURLs = append(keyURLs, originURLs(s.Info.Origin)...)
	return hosts, in, keyURLs, ""
}
