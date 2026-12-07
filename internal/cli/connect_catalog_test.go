package cli

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"strings"
	"sync"
	"testing"

	"github.com/keylatch/keylatch/internal/appcatalog"
	"github.com/keylatch/keylatch/internal/customsecret"
	"github.com/keylatch/keylatch/internal/exitcode"
	"github.com/keylatch/keylatch/internal/llmcontext"
	"github.com/keylatch/keylatch/internal/paths"
	"github.com/keylatch/keylatch/internal/registry"
	"github.com/keylatch/keylatch/internal/testutil"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func catalogApp(id string, verified bool) appcatalog.Entry {
	return appcatalog.Entry{
		App: id, Name: strings.ToUpper(id[:1]) + id[1:], Category: "ai",
		Hosts:      []string{"api.acme.example"},
		Inject:     customsecret.Injection{Kind: customsecret.InjectHeader, Name: "Authorization", Format: "Bearer {value}"},
		BaseURLEnv: "ACME_BASE_URL",
		KeyURL:     "https://acme.example/keys", Source: "https://acme.example/docs", Verified: verified,
	}
}

// withCatalog replaces the embedded catalog for the test.
func withCatalog(t *testing.T, entries ...appcatalog.Entry) {
	t.Helper()
	prev := loadCatalog
	loadCatalog = func() ([]appcatalog.Entry, error) { return entries, nil }
	t.Cleanup(func() { loadCatalog = prev })
}

func withTerminal(t *testing.T, on bool) {
	t.Helper()
	prev := interactiveStdin
	interactiveStdin = func() bool { return on }
	t.Cleanup(func() { interactiveStdin = prev })
}

// catalogFixture is a secretFixture with the test catalog loaded.
func catalogFixture(t *testing.T, entries ...appcatalog.Entry) *caFixture {
	t.Helper()
	f := secretFixture(t)
	testutil.ClearLLMSessionEnv(t)
	t.Cleanup(func() { _ = registry.InitFromConfig(context.Background(), llmcontext.DefaultLookup) })
	if len(entries) == 0 {
		entries = []appcatalog.Entry{catalogApp("acmeapp", true), catalogApp("shady", false)}
	}
	withCatalog(t, entries...)
	return f
}

func findSecret(t *testing.T, name string) (customsecret.Secret, error) {
	t.Helper()
	return customsecret.Find(paths.CustomSecrets(llmcontext.DefaultLookup), name)
}

func TestConnectCatalogAppWithReferenceStoresOnlyTheReference(t *testing.T) {
	f := catalogFixture(t)
	const ref = "op://Private/acme/key"

	out, errOut, err := caRun(t, nil, "connection", "add", "acmeapp", "--ref", ref)
	require.NoError(t, err, errOut)
	assert.Contains(t, out, "op reference")

	got, err := storedValue(t, f, "acmeapp")
	require.NoError(t, err)
	assert.Equal(t, ref, string(got))
	s, err := findSecret(t, "acmeapp")
	require.NoError(t, err)
	assert.Equal(t, "op", s.RefScheme)

	for _, bad := range []string{secretTestValue, "https://example.com/key", "plain-text-key"} {
		_, errOut, err := caRun(t, nil, "connection", "add", "shady", "--accept-unverified", "--ref", bad)
		require.Error(t, err, bad)
		assert.Equal(t, exitcode.UserError, caExitCode(err))
		assert.NotContains(t, errOut+err.Error(), bad, "a rejected reference is not echoed")
	}
	_, err = findSecret(t, "shady")
	assert.ErrorIs(t, err, customsecret.ErrNotFound)
}

func TestTemplateIDWinsOverACatalogID(t *testing.T) {
	_ = catalogFixture(t, catalogApp("openrouter", true), catalogApp("acmeapp", true))
	require.NoError(t, registry.InitFromConfig(context.Background(), llmcontext.DefaultLookup))

	_, ok := catalogEntry("openrouter")
	assert.False(t, ok, "a template id is never a catalog app")
	_, ok = catalogEntry("acmeapp")
	assert.True(t, ok)

	ix, err := catalogIndex()
	require.NoError(t, err)
	hits, _ := ix.Search(appcatalog.Query{Text: "openrouter"})
	require.NotEmpty(t, hits)
	assert.Equal(t, appcatalog.KindTemplate, hits[0].Kind)
	count := 0
	for _, h := range hits {
		if h.ID == "openrouter" {
			count++
		}
	}
	assert.Equal(t, 1, count)

	// Connecting it takes the template path, which refuses a catalog-only flag.
	_, _, err = caRun(t, nil, "connection", "add", "openrouter", "--ref", "op://Private/a/b")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "catalog apps only")
}

func TestConnectCatalogAppAgainSaysItExists(t *testing.T) {
	_ = catalogFixture(t)
	_, errOut, err := caRun(t, caStdinFile(t, secretTestValue), "connection", "add", "acmeapp")
	require.NoError(t, err, errOut)
	_, _, err = caRun(t, caStdinFile(t, "another-0123456789"), "connection", "add", "acmeapp")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "already exists")
}

func TestConnectUnknownIDSuggestsMatches(t *testing.T) {
	var entries []appcatalog.Entry
	for i := 1; i <= 8; i++ {
		entries = append(entries, catalogApp(fmt.Sprintf("multi%d", i), true))
	}
	_ = catalogFixture(t, entries...)

	_, _, err := caRun(t, nil, "connection", "add", "multii")
	require.Error(t, err)
	assert.Equal(t, exitcode.UserError, caExitCode(err))
	msg := err.Error()
	assert.Contains(t, msg, `"multii"`)
	assert.Contains(t, msg, "keylatch connection add")
	for i := 1; i <= 5; i++ {
		assert.Contains(t, msg, fmt.Sprintf("multi%d ", i))
	}
	for i := 6; i <= 8; i++ {
		assert.NotContains(t, msg, fmt.Sprintf("multi%d ", i), "only the top five are listed")
	}

	_, _, err = caRun(t, nil, "connection", "add", "zzzzzzzz")
	require.Error(t, err)
	assert.NotContains(t, err.Error(), "Closest matches")
	assert.Contains(t, err.Error(), "keylatch connection add")
}

// withPickerInput feeds the picker's line reader.
func withPickerInput(t *testing.T, input string) {
	t.Helper()
	prev := stdinScannerFn
	scannerOnce, sharedScanner = &sync.Once{}, nil
	stdinScannerFn = func() *bufio.Scanner { return bufio.NewScanner(strings.NewReader(input)) }
	t.Cleanup(func() {
		stdinScannerFn = prev
		scannerOnce, sharedScanner = &sync.Once{}, nil
	})
}

func TestConnectPickerConnectsTheChosenApp(t *testing.T) {
	f := catalogFixture(t)
	withPickerInput(t, "acmeap\n1\nn\n")
	out, errOut, err := caRun(t, caStdinFile(t, secretTestValue), "connection", "add")
	require.NoError(t, err, errOut)
	assert.Contains(t, errOut, "  1) acmeapp")
	assert.Contains(t, out, "secret added: acmeapp")
	got, err := storedValue(t, f, "acmeapp")
	require.NoError(t, err)
	assert.Equal(t, secretTestValue, string(got))
}

func TestConnectPickerCanTakeAVaultItemReference(t *testing.T) {
	f := catalogFixture(t)
	const ref = "op://Private/acme/key"
	withPickerInput(t, "acmeap\n1\ny\n"+ref+"\n")
	out, errOut, err := caRun(t, nil, "connection", "add")
	require.NoError(t, err, errOut)
	assert.Contains(t, out, "op reference")
	got, err := storedValue(t, f, "acmeapp")
	require.NoError(t, err)
	assert.Equal(t, ref, string(got))
}

func TestConnectPickerCancels(t *testing.T) {
	_ = catalogFixture(t)
	for _, input := range []string{"", "\n", "acmeap\n\n"} {
		withPickerInput(t, input)
		_, _, err := caRun(t, nil, "connection", "add")
		require.Error(t, err, "%q", input)
		assert.Equal(t, exitcode.UserError, caExitCode(err))
		assert.Contains(t, err.Error(), "cancelled")
	}
	_, err := findSecret(t, "acmeapp")
	assert.ErrorIs(t, err, customsecret.ErrNotFound)
}

func pickerLines(lines ...string) func() string {
	i := 0
	return func() string {
		if i >= len(lines) {
			return ""
		}
		i++
		return lines[i-1]
	}
}

func pickerIndex() *appcatalog.Index {
	items := []appcatalog.Item{
		{ID: "stripe", Name: "Stripe", Category: "payments", Kind: appcatalog.KindTemplate},
		{ID: "acmeapp", Name: "Acmeapp", Category: "ai", Kind: appcatalog.KindCatalog, Verified: true},
		{ID: "shady", Name: "Shady", Category: "ai", Kind: appcatalog.KindCatalog},
	}
	for i := range 12 {
		items = append(items, appcatalog.Item{ID: fmt.Sprintf("bulk%02d", i), Name: "Bulk", Category: "data", Kind: appcatalog.KindCatalog, Verified: true})
	}
	return appcatalog.NewIndex(items)
}

func TestPickProvider(t *testing.T) {
	type picked struct {
		id, ref, out string
		err          error
	}
	run := func(lines ...string) picked {
		cmd := newConnectCmd()
		var errOut bytes.Buffer
		cmd.SetErr(&errOut)
		id, err := pickProvider(cmd, pickerIndex(), pickerLines(lines...))
		ref, _ := cmd.Flags().GetString("ref")
		return picked{id: id, ref: ref, out: errOut.String(), err: err}
	}

	t.Run("a template is returned without further questions", func(t *testing.T) {
		p := run("stripe", "1")
		require.NoError(t, p.err)
		assert.Equal(t, "stripe", p.id)
		assert.Empty(t, p.ref)
	})

	t.Run("a catalog app asks about a vault item", func(t *testing.T) {
		p := run("acmeapp", "1", "n")
		require.NoError(t, p.err)
		assert.Equal(t, "acmeapp", p.id)
		assert.Empty(t, p.ref)
		assert.Contains(t, p.out, "existing vault item")
	})

	t.Run("the vault item reference becomes --ref", func(t *testing.T) {
		p := run("acmeapp", "1", "yes", "  op://Private/acme/key ")
		require.NoError(t, p.err)
		assert.Equal(t, "acmeapp", p.id)
		assert.Equal(t, "op://Private/acme/key", p.ref)
	})

	t.Run("an empty reference cancels", func(t *testing.T) {
		assert.ErrorIs(t, run("acmeapp", "1", "y", "").err, errPickCancelled)
	})

	t.Run("categories, unverified marks and the cap", func(t *testing.T) {
		p := run("category:ai", "2", "n")
		require.NoError(t, p.err)
		assert.Equal(t, "shady", p.id)
		assert.Contains(t, p.out, "2) shady")
		assert.Contains(t, p.out, "(unverified)")

		p = run("category:data")
		assert.ErrorIs(t, p.err, errPickCancelled)
		assert.Contains(t, p.out, "10) bulk09")
		assert.Contains(t, p.out, "2 more, refine the search")
	})

	t.Run("bad numbers and no matches ask again", func(t *testing.T) {
		p := run("7", "nothing-like-it", "0", "stripe", "1")
		require.NoError(t, p.err)
		assert.Equal(t, "stripe", p.id)
		assert.Contains(t, p.out, "There is no result 7.")
		assert.Contains(t, p.out, `No matches for "nothing-like-it".`)
		assert.Contains(t, p.out, "There is no result 0.")
	})

	t.Run("end of input cancels", func(t *testing.T) {
		assert.ErrorIs(t, run().err, errPickCancelled)
		assert.ErrorIs(t, run("stripe").err, errPickCancelled)
	})
}
