// Package appcatalog holds the apps compiled into the binary that can be
// connected as a custom secret without writing the host and injection rule by
// hand. An entry is only a preset for `secret add`: connecting one goes through
// the same storage, host enforcement and approval as any custom secret.
//
// Entries live in entries/<category>.jsonl, one JSON object per line, and are
// parsed and indexed on first use, so commands that never touch the catalog pay
// nothing for it.
package appcatalog

import (
	"bufio"
	"bytes"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/keylatch/keylatch/internal/customsecret"
)

//go:embed entries/*.jsonl
var entriesFS embed.FS

// FileExt is the extension of an entry file; the name before it is the category.
const FileExt = ".jsonl"

var categoryRe = regexp.MustCompile(`^[a-z][a-z0-9-]{0,31}$`)

// Entry is one catalog app.
type Entry struct {
	// App is the id users type; it becomes the custom secret name.
	App      string   `json:"app"`
	Name     string   `json:"name"`
	Category string   `json:"category"`
	Aliases  []string `json:"aliases,omitempty"`
	// Hosts are exact lowercase HTTPS hostnames; the first receives base-URL traffic.
	Hosts  []string               `json:"hosts"`
	Inject customsecret.Injection `json:"inject"`
	// BaseURLEnv is the env var the app's SDK reads for its base URL.
	BaseURLEnv string `json:"base_url_env,omitempty"`
	// KeyURL is the page where the user creates the API key.
	KeyURL string `json:"key_url"`
	// Source is the vendor documentation or machine-readable spec the entry came from.
	Source string `json:"source"`
	// Verified is true only when the hosts and the auth header were checked
	// against the vendor's own documentation.
	Verified bool `json:"verified"`
}

// Secret returns the custom secret this entry presets, in canonical form.
func (e Entry) Secret(now time.Time) (customsecret.Secret, error) {
	s := customsecret.Secret{
		Name:       e.App,
		Hosts:      append([]string(nil), e.Hosts...),
		Injection:  e.Inject,
		BaseURLEnv: e.BaseURLEnv,
		CreatedAt:  now.UTC(),
	}
	return s, s.Normalize()
}

// File is the content of one entry file.
type File struct {
	Name string
	Data []byte
}

var (
	loadOnce sync.Once
	loaded   []Entry
	loadErr  error
)

func embeddedFiles() ([]File, error) {
	dir, err := entriesFS.ReadDir("entries")
	if err != nil {
		return nil, fmt.Errorf("app catalog: %w", err)
	}
	var files []File
	for _, f := range dir {
		data, err := entriesFS.ReadFile(path.Join("entries", f.Name()))
		if err != nil {
			return nil, fmt.Errorf("app catalog: %w", err)
		}
		files = append(files, File{Name: f.Name(), Data: data})
	}
	return files, nil
}

// Entries returns the validated embedded entries sorted by id.
func Entries() ([]Entry, error) {
	loadOnce.Do(func() {
		files, err := embeddedFiles()
		if err != nil {
			loadErr = err
			return
		}
		loaded, loadErr = Load(files, nil)
	})
	return append([]Entry(nil), loaded...), loadErr
}

// LoadEmbedded validates the embedded entries again, including the check that
// no id is a provider template id, and returns every problem found.
func LoadEmbedded(isTemplate func(id string) bool) ([]Entry, error) {
	files, err := embeddedFiles()
	if err != nil {
		return nil, err
	}
	return Load(files, isTemplate)
}

// Get returns the embedded entry with the given id.
func Get(app string) (Entry, bool) {
	entries, err := Entries()
	if err != nil {
		return Entry{}, false
	}
	i := sort.Search(len(entries), func(i int) bool { return entries[i].App >= app })
	if i < len(entries) && entries[i].App == app {
		return entries[i], true
	}
	return Entry{}, false
}

type located struct {
	Entry
	loc string
}

// Load parses and validates entry files, and returns the entries sorted by id.
// Every problem found is reported, each with its file and line. isTemplate, when
// given, rejects ids that are already provider template ids.
func Load(files []File, isTemplate func(id string) bool) ([]Entry, error) {
	var errs []error
	var all []located
	for _, f := range files {
		if filepath.Ext(f.Name) != FileExt {
			errs = append(errs, fmt.Errorf("%s: entry files end in %s", f.Name, FileExt))
			continue
		}
		category := strings.TrimSuffix(filepath.Base(f.Name), FileExt)
		sc := bufio.NewScanner(bytes.NewReader(f.Data))
		sc.Buffer(make([]byte, 0, 64*1024), 1<<20)
		for line := 1; sc.Scan(); line++ {
			raw := bytes.TrimSpace(sc.Bytes())
			if len(raw) == 0 {
				continue
			}
			loc := fmt.Sprintf("%s:%d", f.Name, line)
			var e Entry
			dec := json.NewDecoder(bytes.NewReader(raw))
			dec.DisallowUnknownFields()
			if err := dec.Decode(&e); err != nil {
				errs = append(errs, fmt.Errorf("%s: %w", loc, err))
				continue
			}
			if dec.More() {
				errs = append(errs, fmt.Errorf("%s: more than one JSON value on the line", loc))
				continue
			}
			if e.Category != category {
				errs = append(errs, fmt.Errorf("%s: %q has category %q; the file holds only %q", loc, e.App, e.Category, category))
			}
			all = append(all, located{e, loc})
		}
		if err := sc.Err(); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", f.Name, err))
		}
	}
	errs = append(errs, validate(all, isTemplate)...)
	if len(errs) > 0 {
		return nil, errors.Join(errs...)
	}
	entries := make([]Entry, len(all))
	for i, l := range all {
		entries[i] = l.Entry
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].App < entries[j].App })
	return entries, nil
}

// Validate checks entries as Load does, without files.
func Validate(entries []Entry, isTemplate func(id string) bool) error {
	all := make([]located, len(entries))
	for i, e := range entries {
		all[i] = located{e, "entry " + e.App}
	}
	return errors.Join(validate(all, isTemplate)...)
}

func validate(all []located, isTemplate func(id string) bool) []error {
	var errs []error
	ids := make(map[string]string, len(all))
	for _, l := range all {
		if err := validateEntry(l.Entry); err != nil {
			errs = append(errs, fmt.Errorf("%s: %q: %w", l.loc, l.App, err))
		}
		if prev, dup := ids[l.App]; dup {
			errs = append(errs, fmt.Errorf("%s: id %q is already used at %s", l.loc, l.App, prev))
		} else {
			ids[l.App] = l.loc
		}
		if isTemplate != nil && isTemplate(l.App) {
			errs = append(errs, fmt.Errorf("%s: id %q is already a provider template id", l.loc, l.App))
		}
	}
	aliases := map[string]string{}
	for _, l := range all {
		for _, a := range l.Aliases {
			if _, isID := ids[a]; isID {
				errs = append(errs, fmt.Errorf("%s: alias %q of %q is another entry's id", l.loc, a, l.App))
			} else if prev, dup := aliases[a]; dup {
				errs = append(errs, fmt.Errorf("%s: alias %q is already used at %s", l.loc, a, prev))
			} else {
				aliases[a] = l.loc
			}
		}
	}
	return errs
}

func validateEntry(e Entry) error {
	if err := customsecret.ValidateName(e.App); err != nil {
		return err
	}
	if n := strings.TrimSpace(e.Name); n == "" || n != e.Name || len(n) > 64 || hasControl(n) {
		return errors.New("name must be 1-64 characters without surrounding spaces or control characters")
	}
	if !categoryRe.MatchString(e.Category) {
		return fmt.Errorf("category %q must be lowercase letters, digits and hyphens", e.Category)
	}
	if len(e.Aliases) > 8 {
		return errors.New("at most 8 aliases")
	}
	for _, a := range e.Aliases {
		if a == "" || a != strings.ToLower(strings.TrimSpace(a)) || len(a) > 64 || hasControl(a) {
			return fmt.Errorf("alias %q must be lowercase, trimmed and non-empty", a)
		}
		if a == e.App {
			return fmt.Errorf("alias %q repeats the id", a)
		}
	}
	if len(e.Hosts) == 0 {
		return errors.New("at least one host is required")
	}
	for _, h := range e.Hosts {
		n, err := customsecret.NormalizeHost(h)
		if err != nil {
			return err
		}
		if n != h {
			return fmt.Errorf("host %q must be lowercase", h)
		}
	}
	s, err := e.Secret(time.Time{})
	if err != nil {
		return err
	}
	if len(s.Hosts) != len(e.Hosts) {
		return errors.New("hosts must be unique")
	}
	for field, raw := range map[string]string{"key_url": e.KeyURL, "source": e.Source} {
		if u, err := url.Parse(raw); err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil {
			return fmt.Errorf("%s %q must be an https URL", field, raw)
		}
	}
	return nil
}

func hasControl(s string) bool {
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return true
		}
	}
	return false
}
