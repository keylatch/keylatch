package appcatalog

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// entryLine returns one valid entry line; edit changes the decoded object first.
func entryLine(t testing.TB, app string, edit func(m map[string]any)) string {
	t.Helper()
	m := map[string]any{
		"app": app, "name": strings.ToUpper(app[:1]) + app[1:], "category": "ai",
		"hosts":   []string{"api." + app + ".example"},
		"inject":  map[string]any{"kind": "header", "name": "Authorization", "format": "Bearer {value}"},
		"key_url": "https://" + app + ".example/keys", "source": "https://" + app + ".example/docs", "verified": true,
	}
	if edit != nil {
		edit(m)
	}
	b, err := json.Marshal(m)
	require.NoError(t, err)
	return string(b)
}

func aiFile(lines ...string) []File {
	return []File{{Name: "ai.jsonl", Data: []byte(strings.Join(lines, "\n") + "\n")}}
}

func TestLoadAcceptsAValidEntry(t *testing.T) {
	entries, err := Load(aiFile(entryLine(t, "acme", nil), entryLine(t, "beta", nil)), nil)
	require.NoError(t, err)
	require.Len(t, entries, 2)
	assert.Equal(t, "acme", entries[0].App)
	s, err := entries[0].Secret(time.Unix(0, 0))
	require.NoError(t, err)
	assert.Equal(t, []string{"api.acme.example"}, s.Hosts)
	assert.Equal(t, []string{"/"}, s.Paths)
}

func TestLoadRejectsBadEntries(t *testing.T) {
	set := func(k string, v any) func(map[string]any) { return func(m map[string]any) { m[k] = v } }
	cases := map[string]struct {
		edit func(map[string]any)
		want string
	}{
		"unknown field":      {set("extra", 1), "unknown field"},
		"wildcard host":      {set("hosts", []string{"*.acme.example"}), "wildcards are not supported"},
		"ip host":            {set("hosts", []string{"192.0.2.10"}), "IP literal"},
		"host with port":     {set("hosts", []string{"api.acme.example:8443"}), "bare DNS name"},
		"uppercase host":     {set("hosts", []string{"API.acme.example"}), "must be lowercase"},
		"repeated host":      {set("hosts", []string{"api.acme.example", "api.acme.example"}), "hosts must be unique"},
		"no hosts":           {set("hosts", []string{}), "at least one host"},
		"bad inject kind":    {set("inject", map[string]any{"kind": "cookie", "name": "sid"}), "injection kind"},
		"header without key": {set("inject", map[string]any{"kind": "header", "name": "X-Key", "format": "Bearer"}), "{value}"},
		"query with format":  {set("inject", map[string]any{"kind": "query", "name": "key", "format": "{value}"}), "takes no format"},
		"uppercase id":       {set("app", "Acme"), "must match"},
		"bad category":       {set("category", "AI"), "has category"},
		"wrong file":         {set("category", "data"), "the file holds only"},
		"http source":        {set("source", "http://acme.example/docs"), "must be an https URL"},
		"no source":          {set("source", ""), "must be an https URL"},
		"key url creds":      {set("key_url", "https://u:p@acme.example/keys"), "must be an https URL"},
		"empty name":         {set("name", ""), "name must be"},
		"bad base url env":   {set("base_url_env", "PATH"), "_BASE_URL"},
		"repeated alias id":  {set("aliases", []string{"acme"}), "repeats the id"},
		"uppercase alias":    {set("aliases", []string{"Acme-AI"}), "lowercase"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := Load(aiFile(entryLine(t, "acme", tc.edit)), nil)
			require.Error(t, err)
			assert.Contains(t, err.Error(), "ai.jsonl:1:")
			assert.Contains(t, err.Error(), tc.want)
		})
	}
}

func TestLoadRejectsDuplicatesAndClashes(t *testing.T) {
	alias := func(a ...string) func(map[string]any) { return func(m map[string]any) { m["aliases"] = a } }
	templates := func(id string) bool { return id == "github" }

	cases := map[string]struct {
		files []File
		want  []string
	}{
		"duplicate id": {
			aiFile(entryLine(t, "acme", nil), entryLine(t, "acme", nil)),
			[]string{"ai.jsonl:2:", `id "acme" is already used at ai.jsonl:1`},
		},
		"duplicate id across files": {
			append(aiFile(entryLine(t, "acme", nil)), File{Name: "data.jsonl", Data: []byte(entryLine(t, "acme", func(m map[string]any) { m["category"] = "data" }))}),
			[]string{"data.jsonl:1:", `id "acme" is already used at ai.jsonl:1`},
		},
		"duplicate alias": {
			aiFile(entryLine(t, "acme", alias("shared")), entryLine(t, "beta", alias("shared"))),
			[]string{"ai.jsonl:2:", `alias "shared" is already used at ai.jsonl:1`},
		},
		"alias is another id": {
			aiFile(entryLine(t, "acme", nil), entryLine(t, "beta", alias("acme"))),
			[]string{"ai.jsonl:2:", `alias "acme" of "beta" is another entry's id`},
		},
		"template id": {
			aiFile(entryLine(t, "github", nil)),
			[]string{"ai.jsonl:1:", `id "github" is already a provider template id`},
		},
		"not a jsonl file": {
			[]File{{Name: "ai.json", Data: []byte(entryLine(t, "acme", nil))}},
			[]string{"ai.json: entry files end in .jsonl"},
		},
		"two values on a line": {
			aiFile(entryLine(t, "acme", nil) + " " + entryLine(t, "beta", nil)),
			[]string{"ai.jsonl:1:", "more than one JSON value"},
		},
		"not json": {
			aiFile("{app: acme}"),
			[]string{"ai.jsonl:1:"},
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := Load(tc.files, templates)
			require.Error(t, err)
			for _, w := range tc.want {
				assert.Contains(t, err.Error(), w)
			}
		})
	}
}

func TestLoadReportsEveryProblemWithItsLocation(t *testing.T) {
	bad := func(m map[string]any) { m["hosts"] = []string{"*.x.example"} }
	_, err := Load(aiFile(entryLine(t, "acme", bad), entryLine(t, "good", nil), entryLine(t, "beta", bad)), nil)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "ai.jsonl:1:")
	assert.Contains(t, err.Error(), "ai.jsonl:3:")
	assert.NotContains(t, err.Error(), "ai.jsonl:2:")
}

func TestLoadKeepsThePathItWasGiven(t *testing.T) {
	_, err := Load([]File{{Name: "dir/ai.jsonl", Data: []byte(entryLine(t, "acme", func(m map[string]any) { m["source"] = "" }))}}, nil)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "dir/ai.jsonl:1:")
}

func TestEmbeddedEntriesAreValid(t *testing.T) {
	entries, err := Entries()
	require.NoError(t, err)
	assert.GreaterOrEqual(t, len(entries), 17)

	again, err := LoadEmbedded(func(string) bool { return false })
	require.NoError(t, err)
	assert.Len(t, again, len(entries))

	for _, e := range entries {
		assert.True(t, e.Verified, "%s ships verified", e.App)
		got, ok := Get(e.App)
		require.True(t, ok, e.App)
		assert.Equal(t, e, got)
	}
	_, ok := Get("no-such-app")
	assert.False(t, ok)
}

func TestEmbeddedEntriesAreCheckedAgainstTemplates(t *testing.T) {
	entries, err := Entries()
	require.NoError(t, err)
	_, err = LoadEmbedded(func(id string) bool { return id == entries[0].App })
	require.Error(t, err)
	assert.Contains(t, err.Error(), "already a provider template id")
}

// syntheticFiles builds n valid entries spread over 30 category files.
func syntheticFiles(tb testing.TB, n int) []File {
	tb.Helper()
	const categories = 30
	lines := make([][]string, categories)
	for i := range n {
		c := i % categories
		app := fmt.Sprintf("app%04d", i)
		lines[c] = append(lines[c], entryLine(tb, app, func(m map[string]any) {
			m["category"] = fmt.Sprintf("cat%02d", c)
			m["name"] = fmt.Sprintf("Synthetic Service %04d", i)
			m["aliases"] = []string{fmt.Sprintf("svc%04d", i)}
		}))
	}
	files := make([]File, categories)
	for c := range files {
		files[c] = File{Name: fmt.Sprintf("cat%02d.jsonl", c), Data: []byte(strings.Join(lines[c], "\n") + "\n")}
	}
	return files
}

func TestLargeCatalogLoadsAndSearchesQuickly(t *testing.T) {
	files := syntheticFiles(t, 3000)
	// Wall-clock budgets flake on shared CI runners under -race; -short or -race keeps the correctness checks only.
	timed := !testing.Short() && !raceEnabled

	start := time.Now()
	entries, err := Load(files, nil)
	require.NoError(t, err)
	require.Len(t, entries, 3000)
	if timed {
		assert.Less(t, time.Since(start), 10*time.Second, "loading 3000 entries")
	}

	ix := NewIndex(Items(entries))
	start = time.Now()
	for _, q := range []string{"app1234", "svc2999", "synthetc servce", "category:cat07", "app12", "nothing-like-it"} {
		hits, total := ix.Search(Query{Text: q, Limit: 10})
		assert.LessOrEqual(t, len(hits), 10)
		assert.GreaterOrEqual(t, total, len(hits))
	}
	if timed {
		assert.Less(t, time.Since(start), 5*time.Second, "six searches over 3000 entries")
	}

	hits, _ := ix.Search(Query{Text: "app1234", Limit: 3})
	require.NotEmpty(t, hits)
	assert.Equal(t, "app1234", hits[0].ID)
	hits, _ = ix.Search(Query{Text: "svc2999", Limit: 3})
	require.NotEmpty(t, hits)
	assert.Equal(t, "app2999", hits[0].ID, "an alias finds its entry")
}

func BenchmarkLoad3000(b *testing.B) {
	files := syntheticFiles(b, 3000)
	b.ResetTimer()
	for range b.N {
		if _, err := Load(files, nil); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkSearch3000(b *testing.B) {
	entries, err := Load(syntheticFiles(b, 3000), nil)
	require.NoError(b, err)
	ix := NewIndex(Items(entries))
	b.ResetTimer()
	for range b.N {
		ix.Search(Query{Text: "synthetc servce", Limit: 10})
	}
}
