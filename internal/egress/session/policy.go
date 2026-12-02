// Package session runs one job's egress over unix sockets: allowlisted tunnels, credential swap for bound hosts, live policy and stats.
package session

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/keylatch/keylatch/internal/registry"
)

// Policy limits and defaults.
const (
	policyVersion           = 1
	DefaultTTL              = 2 * time.Hour
	MinTTL                  = time.Minute
	MaxTTL                  = 8 * time.Hour
	DefaultMaxSubstitutions = 2000
	maxPolicyFile           = 1 << 20
)

// Policy is the session policy file.
type Policy struct {
	Version int `yaml:"version"`
	// TTL is how long the session lives; it must cover the job's wall clock.
	TTL time.Duration `yaml:"ttl"`
	// MaxSubstitutions bounds the requests that get a credential, all fields together.
	MaxSubstitutions int `yaml:"max_substitutions"`
	// Allow lists host[:port] patterns; the port defaults to 443.
	Allow       []string     `yaml:"allow"`
	Credentials []Credential `yaml:"credentials"`
}

// Credential binds secret fields of one provider to the files that hold them.
type Credential struct {
	Provider string `yaml:"provider"`
	// Fields maps a secret field to its file; a relative path resolves under the credentials directory.
	Fields map[string]string `yaml:"fields"`
}

// TemplateLookup returns the provider template for a slug.
type TemplateLookup func(provider string) (registry.ConnectionTemplate, error)

// LoadOptions tunes how a policy is resolved.
type LoadOptions struct {
	// Lookup resolves providers; nil uses the registry.
	Lookup TemplateLookup
	// CredentialsDir resolves relative credential paths ($CREDENTIALS_DIRECTORY).
	CredentialsDir string
}

// LoadPolicy reads and validates a policy file (YAML, which includes JSON).
func LoadPolicy(path string, o LoadOptions) (Policy, error) {
	f, err := os.Open(path)
	if err != nil {
		return Policy{}, fmt.Errorf("egress policy: %w", err)
	}
	defer func() { _ = f.Close() }()
	data, err := io.ReadAll(io.LimitReader(f, maxPolicyFile+1))
	if err != nil {
		return Policy{}, fmt.Errorf("egress policy: %w", err)
	}
	if len(data) > maxPolicyFile {
		return Policy{}, errors.New("egress policy: file is larger than 1 MiB")
	}
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	var p Policy
	if err := dec.Decode(&p); err != nil {
		if errors.Is(err, io.EOF) {
			return Policy{}, errors.New("egress policy: file is empty")
		}
		return Policy{}, fmt.Errorf("egress policy: %w", err)
	}
	if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return Policy{}, errors.New("egress policy: more than one document")
	}
	if err := p.Validate(o); err != nil {
		return Policy{}, fmt.Errorf("egress policy: %w", err)
	}
	return p, nil
}

// Validate fills defaults, checks every field and resolves credential paths.
func (p *Policy) Validate(o LoadOptions) error {
	if p.Version != policyVersion {
		return fmt.Errorf("version must be %d", policyVersion)
	}
	switch {
	case p.TTL == 0:
		p.TTL = DefaultTTL
	case p.TTL < MinTTL || p.TTL > MaxTTL:
		return fmt.Errorf("ttl must be between %s and %s", MinTTL, MaxTTL)
	}
	switch {
	case p.MaxSubstitutions < 0:
		return errors.New("max_substitutions must not be negative")
	case p.MaxSubstitutions == 0:
		p.MaxSubstitutions = DefaultMaxSubstitutions
	}
	allow, err := cleanAllow(p.Allow)
	if err != nil {
		return err
	}
	p.Allow = allow

	lookup := o.Lookup
	if lookup == nil {
		lookup = registry.Get
	}
	seen := map[string]bool{}
	var bound [][]string
	for i := range p.Credentials {
		c := &p.Credentials[i]
		if c.Provider == "" {
			return errors.New("credentials: provider is required")
		}
		if seen[c.Provider] {
			return fmt.Errorf("credentials: provider %q appears twice", c.Provider)
		}
		seen[c.Provider] = true
		hosts, err := c.validate(lookup, o.CredentialsDir)
		if err != nil {
			return fmt.Errorf("credentials: %s: %w", c.Provider, err)
		}
		for _, h := range hosts {
			probe := strings.Replace(h, "*.", "probe.", 1)
			if !slices.ContainsFunc(p.Allow, func(a string) bool { return registry.MatchAuthority(a, probe) }) {
				return fmt.Errorf("credentials: %s is bound to %s, which is not on allow", c.Provider, h)
			}
		}
		for j, other := range bound {
			if hostsOverlap(hosts, other) {
				return fmt.Errorf("credentials: %s and %s bind the same host", c.Provider, p.Credentials[j].Provider)
			}
		}
		bound = append(bound, hosts)
	}
	return nil
}

// validate checks one provider's fields against its template and returns their bound hosts.
func (c *Credential) validate(lookup TemplateLookup, dir string) ([]string, error) {
	tmpl, err := lookup(c.Provider)
	if err != nil {
		return nil, fmt.Errorf("unknown provider: %w", err)
	}
	b, ok := tmpl.Binding()
	if !ok || len(b.Slots) == 0 {
		return nil, errors.New("the provider declares no host bindings")
	}
	if len(c.Fields) == 0 {
		return nil, errors.New("fields is empty")
	}
	var hosts []string
	for field, file := range c.Fields {
		var slots []registry.Slot
		for _, s := range b.Slots {
			if s.Field == field {
				slots = append(slots, s)
			}
		}
		if len(slots) == 0 {
			return nil, fmt.Errorf("field %q has no slot in the provider's bindings", field)
		}
		if envVar(tmpl, field) == "" {
			return nil, fmt.Errorf("field %q has no environment variable to hand the placeholder to", field)
		}
		for _, s := range slots {
			hosts = append(hosts, s.Hosts...)
		}
		resolved, err := resolveCredentialPath(file, dir)
		if err != nil {
			return nil, fmt.Errorf("field %q: %w", field, err)
		}
		c.Fields[field] = resolved
	}
	return hosts, nil
}

func envVar(t registry.ConnectionTemplate, field string) string {
	for _, f := range t.SecretFields {
		if f.Name == field {
			return f.EnvVar
		}
	}
	return ""
}

func resolveCredentialPath(file, dir string) (string, error) {
	file = strings.TrimSpace(file)
	switch {
	case file == "":
		return "", errors.New("file is empty")
	case filepath.IsAbs(file), isRooted(file):
		return filepath.Clean(file), nil
	case filepath.VolumeName(file) != "":
		return "", errors.New("a file on a drive needs an absolute path")
	case dir == "":
		return "", errors.New("a relative file needs a credentials directory ($CREDENTIALS_DIRECTORY)")
	case !filepath.IsLocal(file):
		return "", errors.New("a relative file must stay inside the credentials directory")
	}
	joined := filepath.Join(dir, file)
	if rel, err := filepath.Rel(dir, joined); err != nil || !filepath.IsLocal(rel) {
		return "", errors.New("a relative file must stay inside the credentials directory")
	}
	return joined, nil
}

// isRooted reports a path that starts at a root without a drive, which is
// not absolute on Windows but is not relative to the credentials directory either.
func isRooted(file string) bool {
	return file != "" && (file[0] == '/' || file[0] == filepath.Separator)
}

// cleanAllow validates host patterns and drops duplicates.
func cleanAllow(in []string) ([]string, error) {
	out := make([]string, 0, len(in))
	for _, a := range in {
		a = strings.TrimSpace(a)
		if a == "" {
			return nil, errors.New("allow: empty entry")
		}
		if err := registry.ValidateHostPattern(a); err != nil {
			return nil, fmt.Errorf("allow: %w", err)
		}
		if !slices.Contains(out, a) {
			out = append(out, a)
		}
	}
	return out, nil
}

// hostsOverlap reports whether any pattern of a can match a host a pattern of b matches.
func hostsOverlap(a, b []string) bool {
	probe := func(p string) string { return strings.Replace(p, "*.", "probe.", 1) }
	for _, x := range a {
		for _, y := range b {
			if registry.MatchAuthority(x, probe(y)) || registry.MatchAuthority(y, probe(x)) {
				return true
			}
		}
	}
	return false
}
