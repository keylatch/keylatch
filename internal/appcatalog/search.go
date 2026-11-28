package appcatalog

import (
	"sort"
	"strings"
	"unicode"
)

// Kind says where an item comes from.
type Kind string

const (
	KindTemplate Kind = "template"
	KindCatalog  Kind = "catalog"
)

// Item is a searchable provider template or catalog entry.
type Item struct {
	ID       string   `json:"id"`
	Name     string   `json:"name"`
	Category string   `json:"category"`
	Kind     Kind     `json:"kind"`
	Verified bool     `json:"verified"`
	Aliases  []string `json:"-"`
}

// Hit is an item with its relevance; higher is better.
type Hit struct {
	Item
	Score int `json:"-"`
}

// Query selects items. Text may contain "category:<name>" words, which act like
// Category. With no words left, the query lists the category by id.
type Query struct {
	Text     string
	Category string
	// Limit caps the hits returned; <= 0 returns all of them.
	Limit int
}

// Items turns catalog entries into searchable items.
func Items(entries []Entry) []Item {
	items := make([]Item, 0, len(entries))
	for _, e := range entries {
		items = append(items, Item{ID: e.App, Name: e.Name, Category: e.Category, Kind: KindCatalog, Verified: e.Verified, Aliases: e.Aliases})
	}
	return items
}

// field is a searchable string normalized once, when the index is built.
type field struct {
	compact string
	words   []string
}

func newField(s string) field {
	words := strings.Fields(normalize(s))
	return field{compact: strings.Join(words, ""), words: words}
}

type indexed struct {
	Item
	id, name, category field
	aliases            []field
}

// Index is a search structure over items, built once and safe for concurrent reads.
type Index struct {
	items      []indexed
	categories []string
}

// NewIndex builds the index. Templates are verified by definition.
func NewIndex(items []Item) *Index {
	ix := &Index{items: make([]indexed, 0, len(items))}
	seen := map[string]bool{}
	for _, it := range items {
		if it.Kind == KindTemplate {
			it.Verified = true
		}
		e := indexed{Item: it, id: newField(it.ID), name: newField(it.Name), category: newField(it.Category)}
		for _, a := range it.Aliases {
			e.aliases = append(e.aliases, newField(a))
		}
		ix.items = append(ix.items, e)
		if !seen[it.Category] {
			seen[it.Category] = true
			ix.categories = append(ix.categories, it.Category)
		}
	}
	sort.Strings(ix.categories)
	return ix
}

// Categories returns the distinct categories in sorted order.
func (ix *Index) Categories() []string { return append([]string(nil), ix.categories...) }

// weights score one field: exact, prefix, word prefix, substring, typo.
type weights [5]int

var (
	idWeights       = weights{100, 80, 70, 60, 45}
	nameWeights     = weights{95, 75, 68, 55, 42}
	aliasWeights    = weights{90, 70, 62, 50, 40}
	categoryWeights = weights{30, 25, 22, 20, 0}
)

// Search ranks items against the query by id, name, alias and category and
// returns the best Limit hits with the total number of matches. Matching is
// case-insensitive and ignores punctuation; it accepts prefixes, substrings and a
// small number of typos. Order: exact, then prefix, then substring, then typo; on a
// tie a provider template comes first, then the lower id.
func (ix *Index) Search(q Query) ([]Hit, int) {
	tokens, categories := parseQuery(q)
	if len(tokens) == 0 && len(categories) == 0 {
		return nil, 0
	}
	whole := strings.Join(tokens, "")
	var hits []Hit
	for i := range ix.items {
		it := &ix.items[i]
		if !inCategories(it.Category, categories) {
			continue
		}
		score := 0
		if len(tokens) > 0 {
			if score = it.score(whole, tokens); score == 0 {
				continue
			}
		}
		hits = append(hits, Hit{Item: it.Item, Score: score})
	}
	ranked := len(tokens) > 0
	sort.Slice(hits, func(i, j int) bool {
		a, b := hits[i], hits[j]
		if a.Score != b.Score {
			return a.Score > b.Score
		}
		if ranked && a.Kind != b.Kind {
			return a.Kind == KindTemplate
		}
		return a.ID < b.ID
	})
	total := len(hits)
	if q.Limit > 0 && len(hits) > q.Limit {
		hits = hits[:q.Limit]
	}
	return hits, total
}

const categoryWord = "category:"

// parseQuery splits the text into search words and category filters.
func parseQuery(q Query) (tokens, categories []string) {
	if c := strings.ToLower(strings.TrimSpace(q.Category)); c != "" {
		categories = append(categories, c)
	}
	var words []string
	wantCategory := false
	for _, w := range strings.Fields(q.Text) {
		switch {
		case wantCategory:
			categories = append(categories, strings.ToLower(w))
			wantCategory = false
		case len(w) >= len(categoryWord) && strings.EqualFold(w[:len(categoryWord)], categoryWord):
			if c := w[len(categoryWord):]; c != "" {
				categories = append(categories, strings.ToLower(c))
			} else {
				wantCategory = true
			}
		default:
			words = append(words, w)
		}
	}
	return strings.Fields(normalize(strings.Join(words, " "))), categories
}

func inCategories(category string, categories []string) bool {
	for _, c := range categories {
		if c != category {
			return false
		}
	}
	return true
}

func (it *indexed) score(whole string, tokens []string) int {
	best := it.fieldsScore(whole)
	if len(tokens) > 1 {
		// Every word must match something; the weakest word sets the score.
		least := 1 << 30
		for _, t := range tokens {
			least = min(least, it.fieldsScore(t))
		}
		best = max(best, least)
	}
	return best
}

func (it *indexed) fieldsScore(q string) int {
	best := max(fieldScore(q, it.id, idWeights), fieldScore(q, it.name, nameWeights), fieldScore(q, it.category, categoryWeights))
	for _, a := range it.aliases {
		best = max(best, fieldScore(q, a, aliasWeights))
	}
	return best
}

// fieldScore scores q, already normalized and without spaces, against one field.
func fieldScore(q string, f field, w weights) int {
	switch {
	case f.compact == "" || q == "":
		return 0
	case f.compact == q:
		return w[0]
	case strings.HasPrefix(f.compact, q):
		return w[1]
	}
	for _, word := range f.words {
		if strings.HasPrefix(word, q) {
			return w[2]
		}
	}
	// A single letter or two would match nearly everything by substring or typo.
	if len(q) < 3 {
		return 0
	}
	if strings.Contains(f.compact, q) {
		return w[3]
	}
	if w[4] == 0 {
		return 0
	}
	tol := 1
	if len(q) >= 8 {
		tol = 2
	}
	closest := tol + 1
	if len(f.compact) > len(q) {
		closest = min(closest, near(q, f.compact[:len(q)], tol))
	}
	closest = min(closest, near(q, f.compact, tol))
	for _, word := range f.words {
		closest = min(closest, near(q, word, tol))
	}
	if closest <= tol {
		return w[4] - closest
	}
	return 0
}

// near is the distance between a and b, or tol+1 when it certainly exceeds tol.
func near(a, b string, tol int) int {
	if d := len(a) - len(b); d > tol || -d > tol {
		return tol + 1
	}
	return distance(a, b)
}

// normalize lowercases s and replaces everything but letters and digits with spaces.
func normalize(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			return unicode.ToLower(r)
		}
		return ' '
	}, s)
}

// distance is the optimal string alignment distance: insertions, deletions,
// substitutions and swaps of adjacent letters each cost one.
func distance(a, b string) int {
	ra, rb := []rune(a), []rune(b)
	prev2 := make([]int, len(rb)+1)
	prev := make([]int, len(rb)+1)
	cur := make([]int, len(rb)+1)
	for j := range prev {
		prev[j] = j
	}
	for i := 1; i <= len(ra); i++ {
		cur[0] = i
		for j := 1; j <= len(rb); j++ {
			cost := 1
			if ra[i-1] == rb[j-1] {
				cost = 0
			}
			cur[j] = min(prev[j]+1, cur[j-1]+1, prev[j-1]+cost)
			if i > 1 && j > 1 && ra[i-1] == rb[j-2] && ra[i-2] == rb[j-1] {
				cur[j] = min(cur[j], prev2[j-2]+1)
			}
		}
		prev2, prev, cur = prev, cur, prev2
	}
	return prev[len(rb)]
}
