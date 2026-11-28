// catalog-specgen turns the APIs.guru OpenAPI directory into app-catalog
// entry files, one <category>.jsonl per category, and a per-provider report.
//
// Usage: go run ./scripts/catalog-specgen -index list.json -specs specs-cache \
//
//	-skip skip.txt -out entries -report report.tsv
package main

import (
	"bytes"
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"

	"github.com/keylatch/keylatch/internal/appcatalog/specgen"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "catalog-specgen:", err)
		os.Exit(1)
	}
}

func run() error {
	index := flag.String("index", "", "local copy of the APIs.guru list.json")
	specs := flag.String("specs", "", "directory caching downloaded specs")
	skipFile := flag.String("skip", "", "file of app ids to leave out, one per line")
	out := flag.String("out", "", "directory receiving <category>.jsonl files")
	report := flag.String("report", "", "TSV report path")
	flag.Parse()
	if *index == "" || *specs == "" || *out == "" || *report == "" {
		return fmt.Errorf("-index, -specs, -out and -report are required")
	}

	data, err := os.ReadFile(*index)
	if err != nil {
		return err
	}
	skip := map[string]bool{}
	if *skipFile != "" {
		raw, err := os.ReadFile(*skipFile)
		if err != nil {
			return err
		}
		for _, line := range strings.Split(string(raw), "\n") {
			if id := strings.TrimSpace(line); id != "" {
				skip[id] = true
			}
		}
	}
	for _, d := range []string{*specs, *out, filepath.Dir(*report)} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			return err
		}
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()

	fetch := specgen.CachedFetcher(*specs, nil)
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

	entries, rows, err := specgen.Run(ctx, data, counted, skip)
	if err != nil {
		return err
	}
	if failures > 0 {
		fmt.Fprintf(os.Stderr, "%d spec downloads failed; first: %v\n", failures, firstErr)
	}

	byCategory := map[string][]specgen.Entry{}
	for _, e := range entries {
		byCategory[e.Category] = append(byCategory[e.Category], e)
	}
	for cat, list := range byCategory {
		var buf bytes.Buffer
		if err := specgen.WriteCategory(&buf, list); err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(*out, cat+".jsonl"), buf.Bytes(), 0o644); err != nil {
			return err
		}
	}
	var buf bytes.Buffer
	if err := specgen.WriteReport(&buf, rows); err != nil {
		return err
	}
	return os.WriteFile(*report, buf.Bytes(), 0o644)
}
