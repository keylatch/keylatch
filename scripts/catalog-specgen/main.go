// catalog-specgen turns the APIs.guru OpenAPI directory into app-catalog
// entry files, one <category>.jsonl per category, and a per-provider report.
//
// Usage: go run ./scripts/catalog-specgen -index list.json -specs specs-cache \
//
//	-skip skip.txt -out entries -report report.tsv
package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"

	"github.com/keylatch/keylatch/internal/appcatalog/specgen"
)

func main() {
	var o specgen.Options
	flag.StringVar(&o.Index, "index", "", "local copy of the APIs.guru list.json")
	flag.StringVar(&o.Specs, "specs", "", "directory caching downloaded specs")
	flag.StringVar(&o.SkipFile, "skip", "", "file of app ids to leave out, one per line")
	flag.StringVar(&o.Out, "out", "", "directory receiving <category>.jsonl files")
	flag.StringVar(&o.Report, "report", "", "TSV report path")
	flag.Parse()
	o.Warn = func(s string) { fmt.Fprintln(os.Stderr, s) }

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	err := specgen.Generate(ctx, o)
	stop()
	if err != nil {
		fmt.Fprintln(os.Stderr, "catalog-specgen:", err)
		os.Exit(1)
	}
}
