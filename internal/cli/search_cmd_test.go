package cli

import (
	"encoding/json"
	"fmt"
	"testing"

	"github.com/keylatch/keylatch/internal/appcatalog"
	"github.com/keylatch/keylatch/internal/crypto/envelope"
	"github.com/keylatch/keylatch/internal/exitcode"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type searchJSON struct {
	Query string `json:"query"`
	Total int    `json:"total"`
	Hits  []struct {
		ID       string `json:"id"`
		Name     string `json:"name"`
		Category string `json:"category"`
		Kind     string `json:"kind"`
		Verified bool   `json:"verified"`
	} `json:"hits"`
	Categories []string `json:"categories"`
}

func searchFixture(t *testing.T, entries ...appcatalog.Entry) {
	t.Helper()
	caNewVault(t, envelope.XChaCha20Poly1305)
	if len(entries) == 0 {
		entries = []appcatalog.Entry{catalogApp("acmeapp", true), catalogApp("shady", false)}
	}
	withCatalog(t, entries...)
}

func TestSearchPrintsATableWithKinds(t *testing.T) {
	searchFixture(t)

	out, errOut, err := caRun(t, nil, "search", "acmeapp")
	require.NoError(t, err, errOut)
	assert.Regexp(t, `ID\s+NAME\s+CATEGORY\s+KIND`, out)
	assert.Regexp(t, `acmeapp\s+Acmeapp\s+ai\s+catalog\n`, out)

	out, _, err = caRun(t, nil, "search", "shady")
	require.NoError(t, err)
	assert.Regexp(t, `shady\s+Shady\s+ai\s+catalog \(unverified\)`, out)

	out, _, err = caRun(t, nil, "search", "openrouter")
	require.NoError(t, err)
	assert.Regexp(t, `openrouter\s+.*\s+template\n`, out)
}

func TestSearchJSON(t *testing.T) {
	searchFixture(t)
	out, errOut, err := caRun(t, nil, "search", "shady", "--json")
	require.NoError(t, err, errOut)
	var got searchJSON
	require.NoError(t, json.Unmarshal([]byte(out), &got), out)
	assert.Equal(t, "shady", got.Query)
	require.NotEmpty(t, got.Hits)
	assert.Equal(t, "shady", got.Hits[0].ID)
	assert.Equal(t, "catalog", got.Hits[0].Kind)
	assert.False(t, got.Hits[0].Verified)
	assert.Empty(t, got.Categories)

	out, _, err = caRun(t, nil, "search", "nothing-like-it", "--json")
	require.NoError(t, err)
	assert.Contains(t, out, `"hits": []`)
}

func TestSearchLimitSaysHowManyAreLeft(t *testing.T) {
	var entries []appcatalog.Entry
	for i := 1; i <= 8; i++ {
		entries = append(entries, catalogApp(fmt.Sprintf("multi%d", i), true))
	}
	searchFixture(t, entries...)

	out, _, err := caRun(t, nil, "search", "multi", "--limit", "3")
	require.NoError(t, err)
	assert.Contains(t, out, "5 more, refine the query")
	assert.Contains(t, out, "multi3")
	assert.NotContains(t, out, "multi4")

	out, _, err = caRun(t, nil, "search", "multi", "--limit", "0")
	require.NoError(t, err)
	assert.Contains(t, out, "multi8")
	assert.NotContains(t, out, "more, refine")

	_, _, err = caRun(t, nil, "search", "multi", "--limit", "-1")
	require.Error(t, err)
	assert.Equal(t, exitcode.UserError, caExitCode(err))
}

func TestSearchByCategory(t *testing.T) {
	other := catalogApp("mailer", true)
	other.Category = "email-test"
	searchFixture(t, catalogApp("acmeapp", true), other)

	out, _, err := caRun(t, nil, "search", "--category", "email-test")
	require.NoError(t, err)
	assert.Contains(t, out, "mailer")
	assert.NotContains(t, out, "acmeapp")

	out, _, err = caRun(t, nil, "search", "category:email-test")
	require.NoError(t, err)
	assert.Contains(t, out, "mailer")

	out, _, err = caRun(t, nil, "search", "--category", "no-such-category")
	require.NoError(t, err)
	assert.Contains(t, out, "No matches")
}

func TestSearchWithoutAQueryListsCategories(t *testing.T) {
	searchFixture(t)
	out, _, err := caRun(t, nil, "search")
	require.NoError(t, err)
	assert.Contains(t, out, "Categories:")
	assert.Contains(t, out, "ai")

	out, _, err = caRun(t, nil, "search", "--json")
	require.NoError(t, err)
	var got searchJSON
	require.NoError(t, json.Unmarshal([]byte(out), &got))
	assert.Contains(t, got.Categories, "ai")
	assert.Empty(t, got.Hits)
}

func TestSearchLeavesOutCatalogIDsThatAreTemplates(t *testing.T) {
	searchFixture(t, catalogApp("openrouter", true))
	out, _, err := caRun(t, nil, "search", "openrouter", "--json")
	require.NoError(t, err)
	var got searchJSON
	require.NoError(t, json.Unmarshal([]byte(out), &got))
	count := 0
	for _, h := range got.Hits {
		if h.ID == "openrouter" {
			count++
			assert.Equal(t, "template", h.Kind)
		}
	}
	assert.Equal(t, 1, count)
}

func TestSearchWorksInAnAgentSession(t *testing.T) {
	searchFixture(t)
	caSetLLMSession(t)
	out, _, err := caRun(t, nil, "search", "acmeapp")
	require.NoError(t, err)
	assert.Contains(t, out, "acmeapp")
}

func TestKindLabel(t *testing.T) {
	assert.Equal(t, "template", kindLabel(appcatalog.Item{Kind: appcatalog.KindTemplate, Verified: true}))
	assert.Equal(t, "catalog", kindLabel(appcatalog.Item{Kind: appcatalog.KindCatalog, Verified: true}))
	assert.Equal(t, "catalog (unverified)", kindLabel(appcatalog.Item{Kind: appcatalog.KindCatalog}))
}
