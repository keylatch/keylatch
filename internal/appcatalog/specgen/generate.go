package specgen

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
)

// Options locate the inputs and outputs of Generate.
type Options struct {
	Index    string       // local copy of the APIs.guru list.json
	Specs    string       // directory caching downloaded specs
	SkipFile string       // optional file of app ids to leave out, one per line
	Out      string       // directory receiving <category>.jsonl files
	Report   string       // TSV report path
	Client   *http.Client // nil uses the default spec client
	Warn     func(string) // receives download failure summaries; nil discards them
}

// Generate writes one <category>.jsonl per category into Out plus the report.
func Generate(ctx context.Context, o Options) error {
	if o.Index == "" || o.Specs == "" || o.Out == "" || o.Report == "" {
		return fmt.Errorf("-index, -specs, -out and -report are required")
	}
	data, err := os.ReadFile(o.Index)
	if err != nil {
		return err
	}
	skip := map[string]bool{}
	if o.SkipFile != "" {
		raw, err := os.ReadFile(o.SkipFile)
		if err != nil {
			return err
		}
		for _, line := range strings.Split(string(raw), "\n") {
			if id := strings.TrimSpace(line); id != "" {
				skip[id] = true
			}
		}
	}
	for _, d := range []string{o.Specs, o.Out, filepath.Dir(o.Report)} {
		if err := os.MkdirAll(d, 0o750); err != nil {
			return err
		}
	}

	fetch := CachedFetcher(o.Specs, o.Client)
	var mu sync.Mutex
	failures, firstErr := 0, error(nil)
	counted := func(ctx context.Context, key, url string) ([]byte, error) {
		b, err := fetch(ctx, key, url)
		if err != nil {
			mu.Lock()
			failures++
			if firstErr == nil {
				firstErr = err
			}
			mu.Unlock()
		}
		return b, err
	}

	entries, rows, err := Run(ctx, data, counted, skip)
	if err != nil {
		return err
	}
	if failures > 0 && o.Warn != nil {
		o.Warn(fmt.Sprintf("%d spec downloads failed; first: %v", failures, firstErr))
	}

	byCategory := map[string][]Entry{}
	for _, e := range entries {
		byCategory[e.Category] = append(byCategory[e.Category], e)
	}
	cats := make([]string, 0, len(byCategory))
	for cat := range byCategory {
		cats = append(cats, cat)
	}
	sort.Strings(cats)
	for _, cat := range cats {
		list := byCategory[cat]
		var buf bytes.Buffer
		if err := WriteCategory(&buf, list); err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(o.Out, cat+".jsonl"), buf.Bytes(), 0o600); err != nil {
			return err
		}
	}
	var buf bytes.Buffer
	if err := WriteReport(&buf, rows); err != nil {
		return err
	}
	return os.WriteFile(o.Report, buf.Bytes(), 0o600)
}
