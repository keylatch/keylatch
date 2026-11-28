package appcatalog

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func testIndex() *Index {
	return NewIndex([]Item{
		{ID: "openai", Name: "OpenAI", Category: "ai", Kind: KindTemplate},
		{ID: "anthropic", Name: "Anthropic", Category: "ai", Kind: KindTemplate},
		{ID: "github", Name: "GitHub", Category: "dev", Kind: KindTemplate},
		{ID: "gitlab", Name: "GitLab", Category: "dev", Kind: KindTemplate},
		{ID: "stripe", Name: "Stripe", Category: "payments", Kind: KindTemplate},
		{ID: "stripe-connect", Name: "Stripe Connect", Category: "payments", Kind: KindCatalog, Verified: true},
		{ID: "openrouter", Name: "OpenRouter", Category: "ai", Kind: KindCatalog, Verified: true},
		{ID: "xai", Name: "xAI", Category: "ai", Kind: KindCatalog, Verified: true, Aliases: []string{"grok", "x-ai"}},
		{ID: "digitalocean", Name: "DigitalOcean", Category: "cloud", Kind: KindCatalog},
		{ID: "resend", Name: "Resend", Category: "email", Kind: KindCatalog, Verified: true},
	})
}

func ids(hits []Hit) []string {
	out := make([]string, len(hits))
	for i, h := range hits {
		out[i] = h.ID
	}
	return out
}

func TestSearchRanksExactThenPrefixThenAliasThenSubstringThenTypo(t *testing.T) {
	ix := testIndex()

	hits, _ := ix.Search(Query{Text: "stripe"})
	assert.Equal(t, []string{"stripe", "stripe-connect"}, ids(hits), "exact id before a longer id")

	hits, _ = ix.Search(Query{Text: "git"})
	assert.Equal(t, []string{"github", "gitlab", "digitalocean"}, ids(hits), "prefixes before the substring match")

	hits, _ = ix.Search(Query{Text: "grok"})
	require.NotEmpty(t, hits)
	assert.Equal(t, "xai", hits[0].ID, "an alias finds its app")

	hits, _ = ix.Search(Query{Text: "ocean"})
	assert.Equal(t, []string{"digitalocean"}, ids(hits), "substring of an id")

	hits, _ = ix.Search(Query{Text: "open"})
	assert.Equal(t, []string{"openai", "openrouter"}, ids(hits))
}

func TestSearchIsCaseAndPunctuationInsensitive(t *testing.T) {
	ix := testIndex()
	for _, q := range []string{"OPENAI", "Open AI", "open-ai", "  openai  "} {
		hits, _ := ix.Search(Query{Text: q})
		require.NotEmpty(t, hits, q)
		assert.Equal(t, "openai", hits[0].ID, q)
	}
	hits, _ := ix.Search(Query{Text: "x ai"})
	require.NotEmpty(t, hits)
	assert.Equal(t, "xai", hits[0].ID)
}

func TestSearchToleratesTypos(t *testing.T) {
	ix := testIndex()
	cases := map[string]string{
		"opnai":       "openai",
		"stirpe":      "stripe",
		"antropic":    "anthropic",
		"githb":       "github",
		"digitalocen": "digitalocean",
		"resnd":       "resend",
	}
	for typo, want := range cases {
		hits, _ := ix.Search(Query{Text: typo})
		require.NotEmpty(t, hits, typo)
		assert.Equal(t, want, hits[0].ID, typo)
	}
	hits, total := ix.Search(Query{Text: "zzzzzz"})
	assert.Empty(t, hits)
	assert.Zero(t, total)
	hits, _ = ix.Search(Query{Text: "ab"})
	assert.Empty(t, hits, "a two letter query matches only whole words")
}

func TestSearchFiltersByCategory(t *testing.T) {
	ix := testIndex()

	hits, total := ix.Search(Query{Category: "ai"})
	assert.Equal(t, []string{"anthropic", "openai", "openrouter", "xai"}, ids(hits), "a category alone lists it by id")
	assert.Equal(t, 4, total)

	hits, _ = ix.Search(Query{Text: "category:ai"})
	assert.Equal(t, []string{"anthropic", "openai", "openrouter", "xai"}, ids(hits))

	hits, _ = ix.Search(Query{Text: "Category: AI open"})
	assert.Equal(t, []string{"openai", "openrouter"}, ids(hits), "words and a category combine")

	hits, _ = ix.Search(Query{Text: "git", Category: "dev"})
	assert.Equal(t, []string{"github", "gitlab"}, ids(hits), "the category drops the cloud match")

	hits, _ = ix.Search(Query{Text: "open category:dev"})
	assert.Empty(t, hits)

	hits, _ = ix.Search(Query{Text: "category:ai", Category: "dev"})
	assert.Empty(t, hits, "two different categories match nothing")

	hits, _ = ix.Search(Query{Category: "nope"})
	assert.Empty(t, hits)
}

func TestSearchLimitReportsTheTotal(t *testing.T) {
	ix := testIndex()
	hits, total := ix.Search(Query{Category: "ai", Limit: 2})
	assert.Equal(t, []string{"anthropic", "openai"}, ids(hits))
	assert.Equal(t, 4, total)

	hits, total = ix.Search(Query{Category: "ai", Limit: 0})
	assert.Len(t, hits, 4)
	assert.Equal(t, 4, total)
}

func TestSearchTemplateWinsATie(t *testing.T) {
	ix := NewIndex([]Item{
		{ID: "acme-a", Name: "Acme", Category: "ai", Kind: KindCatalog, Verified: true},
		{ID: "acme-b", Name: "Acme", Category: "ai", Kind: KindTemplate},
	})
	hits, _ := ix.Search(Query{Text: "acme"})
	assert.Equal(t, []string{"acme-b", "acme-a"}, ids(hits))
}

func TestSearchEmptyQuery(t *testing.T) {
	hits, total := testIndex().Search(Query{Text: "  "})
	assert.Empty(t, hits)
	assert.Zero(t, total)
}

func TestIndexVerifiedAndCategories(t *testing.T) {
	ix := testIndex()
	assert.Equal(t, []string{"ai", "cloud", "dev", "email", "payments"}, ix.Categories())

	hits, _ := ix.Search(Query{Text: "openai"})
	assert.True(t, hits[0].Verified, "a template is always verified")
	hits, _ = ix.Search(Query{Text: "digitalocean"})
	assert.False(t, hits[0].Verified)
	assert.Equal(t, KindCatalog, hits[0].Kind)
}

func TestItemsKeepEntryFields(t *testing.T) {
	items := Items([]Entry{{App: "a", Name: "A", Category: "ai", Aliases: []string{"x"}, Verified: true}})
	assert.Equal(t, []Item{{ID: "a", Name: "A", Category: "ai", Kind: KindCatalog, Verified: true, Aliases: []string{"x"}}}, items)
}
