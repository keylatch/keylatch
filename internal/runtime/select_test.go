package runtime_test

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keylatch/keylatch/internal/registry"
	"github.com/keylatch/keylatch/internal/runtime"
)

// selectorTable is the mode every shipped template selects. local is what the
// command line picks on its own (no daemon serves placeholders or adapters);
// daemon is what keylatchd picks. A template that is not listed fails the
// test, so a new template must say which mode it selects.
var selectorTable = map[string]struct{ local, daemon runtime.RuntimeMode }{
	"airtable":              {runtime.RuntimeGateway, runtime.RuntimeGateway},
	"anthropic":             {runtime.RuntimeGateway, runtime.RuntimePlaceholder},
	"anthropic-beta":        {runtime.RuntimeGateway, runtime.RuntimeGateway},
	"atlassian":             {runtime.RuntimeGateway, runtime.RuntimeGateway},
	"auth0":                 {runtime.RuntimeGateway, runtime.RuntimeGateway},
	"aws":                   {runtime.RuntimePlaceholder, runtime.RuntimePlaceholder},
	"azure":                 {runtime.RuntimePlaceholder, runtime.RuntimePlaceholder},
	"cargo":                 {runtime.RuntimePlaceholder, runtime.RuntimePlaceholder},
	"cloudflare":            {runtime.RuntimeGateway, runtime.RuntimeGateway},
	"cloudflare-d1":         {runtime.RuntimeGateway, runtime.RuntimeGateway},
	"datadog":               {runtime.RuntimeGateway, runtime.RuntimeGateway},
	"dropbox":               {runtime.RuntimeGateway, runtime.RuntimeGateway}, // unavailable: no runtime serves it
	"elevenlabs":            {runtime.RuntimeGateway, runtime.RuntimeGateway},
	"gcp":                   {runtime.RuntimePlaceholder, runtime.RuntimePlaceholder},
	"github":                {runtime.RuntimeGateway, runtime.RuntimePlaceholder},
	"github-app":            {runtime.RuntimePlaceholder, runtime.RuntimePlaceholder},
	"gitlab":                {runtime.RuntimeGateway, runtime.RuntimeGateway},
	"google-ai":             {runtime.RuntimeGateway, runtime.RuntimeGateway},
	"google_workspace":      {runtime.RuntimeGateway, runtime.RuntimeGateway}, // unavailable: no runtime serves it
	"hashicorp-vault":       {runtime.RuntimePlaceholder, runtime.RuntimePlaceholder},
	"honeycomb":             {runtime.RuntimeGateway, runtime.RuntimeGateway},
	"hubspot":               {runtime.RuntimeGateway, runtime.RuntimeGateway},
	"intercom":              {runtime.RuntimeGateway, runtime.RuntimeGateway},
	"linear":                {runtime.RuntimeGateway, runtime.RuntimeGateway},
	"mailchimp":             {runtime.RuntimeGateway, runtime.RuntimeGateway},
	"mailgun":               {runtime.RuntimeGateway, runtime.RuntimeGateway},
	"make":                  {runtime.RuntimeGateway, runtime.RuntimeGateway},
	"n8n":                   {runtime.RuntimeGateway, runtime.RuntimeGateway},
	"notion":                {runtime.RuntimeGateway, runtime.RuntimeGateway},
	"npm":                   {runtime.RuntimePlaceholder, runtime.RuntimePlaceholder},
	"oauth-refresh":         {runtime.RuntimePlaceholder, runtime.RuntimePlaceholder},
	"okta":                  {runtime.RuntimeGateway, runtime.RuntimeGateway},
	"openai":                {runtime.RuntimeGateway, runtime.RuntimePlaceholder},
	"openrouter":            {runtime.RuntimeGateway, runtime.RuntimeGateway},
	"posthog":               {runtime.RuntimeGateway, runtime.RuntimeGateway},
	"postmark":              {runtime.RuntimeGateway, runtime.RuntimeGateway},
	"pypi":                  {runtime.RuntimePlaceholder, runtime.RuntimePlaceholder},
	"replicate":             {runtime.RuntimeGateway, runtime.RuntimeGateway},
	"salesforce":            {runtime.RuntimeGateway, runtime.RuntimeGateway},
	"sendgrid":              {runtime.RuntimeGateway, runtime.RuntimeGateway},
	"sentry":                {runtime.RuntimeGateway, runtime.RuntimeGateway},
	"slack":                 {runtime.RuntimeGateway, runtime.RuntimeGateway},
	"stripe":                {runtime.RuntimeGateway, runtime.RuntimePlaceholder},
	"supabase":              {runtime.RuntimeGateway, runtime.RuntimePlaceholder},
	"supabase-service-role": {runtime.RuntimeGateway, runtime.RuntimeGateway},
	"turso":                 {runtime.RuntimeGateway, runtime.RuntimeGateway},
	"twilio":                {runtime.RuntimeGateway, runtime.RuntimeGateway},
	"vercel":                {runtime.RuntimeGateway, runtime.RuntimePlaceholder},
	"zapier":                {runtime.RuntimeGateway, runtime.RuntimeGateway},
	"zendesk":               {runtime.RuntimeGateway, runtime.RuntimeGateway},
}

// TestSelectOverAllTemplates checks the mode every shipped template selects,
// with the command line's own capabilities and with a daemon's.
func TestSelectOverAllTemplates(t *testing.T) {
	require.NoError(t, registry.InitFromConfig(context.Background(), func(string) string { return "" }))
	seen := map[string]bool{}
	for _, tmpl := range registry.List() {
		want, ok := selectorTable[tmpl.Provider]
		if !ok {
			t.Errorf("template %q has no row in selectorTable", tmpl.Provider)
			continue
		}
		seen[tmpl.Provider] = true
		assert.Equal(t, want.local, runtime.Select(tmpl, runtime.Served{}), "%s on its own", tmpl.Provider)
		assert.Equal(t, want.daemon, runtime.Select(tmpl, runtime.Served{Placeholder: true, Adapter: true}), "%s through a daemon", tmpl.Provider)
		assert.NotEqual(t, runtime.RuntimeContained, runtime.Select(tmpl, runtime.Served{Placeholder: true, Adapter: true}), "%s: contained is never selected", tmpl.Provider)
		assert.NotEqual(t, runtime.RuntimeRaw, runtime.Select(tmpl, runtime.Served{Placeholder: true, Adapter: true}), "%s: raw is never selected", tmpl.Provider)
	}
	for name := range selectorTable {
		assert.True(t, seen[name], "selectorTable names %q, which is not a shipped template", name)
	}
}

// TestNoTemplatePrefersMinted checks that a minting template never selects the
// minted runtime, so a request for it fails with a daemon error and never hands
// the command a real credential.
func TestNoTemplatePrefersMinted(t *testing.T) {
	require.NoError(t, registry.InitFromConfig(context.Background(), func(string) string { return "" }))
	for _, tmpl := range registry.List() {
		assert.NotEqual(t, registry.RuntimeMinted, tmpl.RuntimeSupport.Preferred, "%s prefers minted", tmpl.Provider)
		assert.NotContains(t, tmpl.RuntimeSupport.Supported, registry.RuntimeMinted, "%s supports minted", tmpl.Provider)
	}
	for _, provider := range []string{"gcp", "azure", "oauth-refresh", "github-app"} {
		tmpl, err := registry.Get(provider)
		require.NoError(t, err)
		for _, served := range []runtime.Served{{}, {Placeholder: true}, {Placeholder: true, Adapter: true}} {
			assert.Equal(t, runtime.RuntimePlaceholder, runtime.Select(tmpl, served), provider)
		}
	}
}

func TestSelectRules(t *testing.T) {
	slots := []registry.Slot{{Field: "token", In: registry.SlotHeader, Name: "Authorization", Hosts: []string{"api.example.test:443"}}}
	bound := func(pref registry.RuntimeMode) registry.ConnectionTemplate {
		return registry.ConnectionTemplate{
			Provider: "x", Hosts: []string{"api.example.test:443"}, Slots: slots,
			RuntimeSupport: registry.RuntimeSupport{Preferred: pref},
		}
	}
	adapterOnly := registry.ConnectionTemplate{
		Provider: "db", Hosts: []string{"db.example.test:5432"},
		Adapter: registry.Adapter{Kind: registry.AdapterPostgres, Field: "password", Hosts: []string{"db.example.test:5432"}},
	}
	daemon := runtime.Served{Placeholder: true, Adapter: true}

	assert.Equal(t, runtime.RuntimeGateway, runtime.Select(bound(registry.RuntimeGateway), runtime.Served{}), "slots are not served without a daemon")
	assert.Equal(t, runtime.RuntimePlaceholder, runtime.Select(bound(registry.RuntimeGateway), daemon), "slots select placeholder when served")
	assert.Equal(t, runtime.RuntimePlaceholder, runtime.Select(bound(registry.RuntimePlaceholder), runtime.Served{}), "a template that prefers placeholder selects it")
	minting := bound(registry.RuntimeMinted)
	minting.MintedFields = []string{"token"}
	assert.Equal(t, runtime.RuntimePlaceholder, runtime.Select(minting, runtime.Served{}), "a minted credential is only served through placeholders")
	assert.Equal(t, runtime.RuntimePlaceholder, runtime.Select(minting, daemon), "a daemon mints inside the placeholder session")
	assert.Equal(t, runtime.RuntimeGateway, runtime.Select(registry.ConnectionTemplate{RuntimeSupport: registry.RuntimeSupport{Preferred: registry.RuntimeMinted}}, daemon), "minted is never selected on its own")
	assert.Equal(t, runtime.RuntimeAdapter, runtime.Select(adapterOnly, daemon), "an adapter binding without slots selects the adapter")
	assert.Equal(t, runtime.RuntimeGateway, runtime.Select(adapterOnly, runtime.Served{}))
	assert.Equal(t, runtime.RuntimeGateway, runtime.Select(registry.ConnectionTemplate{}, daemon), "nothing bound is the gateway")
	assert.NotEqual(t, runtime.RuntimeContained, runtime.Select(bound(registry.RuntimeContained), daemon), "contained is never selected on its own")
	assert.Equal(t, runtime.RuntimeGateway, runtime.Select(registry.ConnectionTemplate{RuntimeSupport: registry.RuntimeSupport{Preferred: registry.RuntimeContained}}, daemon))
}
