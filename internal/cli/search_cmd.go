package cli

import (
	"fmt"
	"io"
	"strings"
	"text/tabwriter"

	"github.com/keylatch/keylatch/internal/appcatalog"
	"github.com/keylatch/keylatch/internal/registry"
	"github.com/spf13/cobra"
)

// loadCatalog returns the catalog entries; tests replace it to inject entries.
var loadCatalog = appcatalog.Entries

// isTemplateID reports whether id is a provider template. A custom secret is
// registered like a template but is not one.
func isTemplateID(id string) bool {
	t, err := registry.Get(id)
	return err == nil && t.Custom == nil
}

// catalogIndex indexes the provider templates and the catalog apps. A catalog id
// that is also a template id is left out: the template always wins.
func catalogIndex() (*appcatalog.Index, error) {
	entries, err := loadCatalog()
	if err != nil {
		return nil, opFailed("%v", err)
	}
	var items []appcatalog.Item
	for _, t := range registry.List() {
		if t.Custom == nil {
			items = append(items, appcatalog.Item{ID: t.Provider, Name: t.DisplayName, Category: t.Category, Kind: appcatalog.KindTemplate})
		}
	}
	for _, it := range appcatalog.Items(entries) {
		if !isTemplateID(it.ID) {
			items = append(items, it)
		}
	}
	return appcatalog.NewIndex(items), nil
}

// catalogEntry returns the catalog app with this id. A template id is never one.
func catalogEntry(id string) (appcatalog.Entry, bool) {
	if isTemplateID(id) {
		return appcatalog.Entry{}, false
	}
	entries, err := loadCatalog()
	if err != nil {
		return appcatalog.Entry{}, false
	}
	for _, e := range entries {
		if e.App == id {
			return e, true
		}
	}
	return appcatalog.Entry{}, false
}

func kindLabel(it appcatalog.Item) string {
	switch {
	case it.Kind == appcatalog.KindCatalog && !it.Verified:
		return "catalog (unverified)"
	case it.Kind == appcatalog.KindCatalog:
		return "catalog"
	}
	return string(it.Kind)
}

type searchResult struct {
	Query      string           `json:"query"`
	Total      int              `json:"total"`
	Hits       []appcatalog.Hit `json:"hits"`
	Categories []string         `json:"categories,omitempty"`
}

func newSearchCmd() *cobra.Command {
	var (
		category string
		limit    int
	)
	cmd := &cobra.Command{
		Use:   "search [query]",
		Short: "Find provider templates and catalog apps to connect",
		Long: `Search the provider templates and the app catalog by id, name, alias or
category. Matching ignores case and tolerates small typos. Put category:<name>
in the query, or use --category, to browse one category; with no query the
categories are listed.

Connect a result with 'keylatch connect <id>'. A catalog app marked unverified
has hosts and an injection rule that were not checked against the vendor's
documentation; connect shows them and asks before storing a key.`,
		Example: `  keylatch search stripe
  keylatch search --category ai --limit 50
  keylatch search "category:email" --json`,
		Args: cobra.ArbitraryArgs,
		RunE: func(c *cobra.Command, args []string) error {
			if limit < 0 {
				return NewUsageError("--limit must be 0 (all) or more")
			}
			ix, err := catalogIndex()
			if err != nil {
				return err
			}
			text := strings.Join(args, " ")
			res := searchResult{Query: text, Hits: []appcatalog.Hit{}}
			hits, total := ix.Search(appcatalog.Query{Text: text, Category: category, Limit: limit})
			if hits != nil {
				res.Hits = hits
			}
			res.Total = total
			if strings.TrimSpace(text) == "" && category == "" {
				res.Categories = ix.Categories()
			}
			if useJSON, _ := c.Flags().GetBool("json"); useJSON {
				return writeJSON(c.OutOrStdout(), res)
			}
			printSearch(c.OutOrStdout(), res)
			return nil
		},
	}
	cmd.Flags().StringVar(&category, "category", "", "only apps in this category")
	cmd.Flags().IntVar(&limit, "limit", 20, "show at most this many results (0 shows all)")
	return cmd
}

func printSearch(out io.Writer, res searchResult) {
	if res.Categories != nil {
		fmt.Fprintf(out, "Categories: %s\n", strings.Join(res.Categories, ", "))
		fmt.Fprintln(out, "Search by name with: keylatch search <query>, or list a category with: keylatch search --category <name>")
		return
	}
	if len(res.Hits) == 0 {
		fmt.Fprintf(out, "No matches for %q. List the categories with: keylatch search\n", res.Query)
		return
	}
	w := tabwriter.NewWriter(out, 0, 4, 2, ' ', 0)
	fmt.Fprintln(w, "ID\tNAME\tCATEGORY\tKIND")
	for _, h := range res.Hits {
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\n", displaySafe(h.ID), displaySafe(h.Name), displaySafe(h.Category), kindLabel(h.Item))
	}
	_ = w.Flush()
	if more := res.Total - len(res.Hits); more > 0 {
		fmt.Fprintf(out, "%d more, refine the query\n", more)
	}
}
