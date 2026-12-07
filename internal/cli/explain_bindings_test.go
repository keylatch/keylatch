package cli

import (
	"bytes"
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keylatch/keylatch/internal/explain"
	"github.com/keylatch/keylatch/internal/llmcontext"
	"github.com/keylatch/keylatch/internal/registry"
)

func withCustomBinding(t *testing.T, known map[string]registry.CustomBinding) {
	t.Helper()
	prev := customBinding
	customBinding = func(_ context.Context, name string) (registry.Binding, error) {
		b, ok := known[name]
		if !ok {
			return registry.Binding{}, errors.New("not found")
		}
		return b.Binding(name), nil
	}
	t.Cleanup(func() { customBinding = prev })
}

func billingBinding() registry.CustomBinding {
	h := []string{"api.billing.example:443"}
	return registry.CustomBinding{
		Hosts: h,
		Slots: []registry.Slot{{Field: "token", In: registry.SlotHeader, Name: "Authorization", Scheme: "Bearer", Hosts: h}},
		Shape: registry.PlaceholderShape{MinLength: 32},
		Env:   map[string]string{"token": "BILLING_API_KEY"},
	}
}

func TestResolveConnectionReadsHostsAndSlotsFromBindings(t *testing.T) {
	withCustomBinding(t, map[string]registry.CustomBinding{"billing-internal": billingBinding()})
	ctx := context.Background()
	require.NoError(t, registry.InitFromConfig(ctx, llmcontext.DefaultLookup))

	tmpl := resolveConnection(ctx, "stripe")
	require.True(t, tmpl.Known)
	require.NotNil(t, tmpl.Binding)
	assert.Equal(t, explain.BindingTemplate, tmpl.Binding.Source)
	assert.Equal(t, tmpl.Binding.Hosts, tmpl.Hosts, "hosts come from the binding, not the allowed-hosts table")
	assert.NotEmpty(t, tmpl.Binding.Slots)

	assert.Equal(t, "postgres", resolveConnection(ctx, "supabase").Adapter, "a database connection names its protocol adapter")
	assert.Empty(t, tmpl.Adapter)

	custom := resolveConnection(ctx, "billing-internal")
	require.True(t, custom.Known)
	assert.Equal(t, explain.BindingCustom, custom.Binding.Source)
	assert.Equal(t, []string{"api.billing.example:443"}, custom.Hosts)
	assert.Equal(t, explain.SlotInfo{Field: "token", In: "header", Name: "Authorization", Hosts: []string{"api.billing.example:443"}}, custom.Binding.Slots[0])

	assert.False(t, resolveConnection(ctx, "nope-nothing").Known, "a name with no template or binding is unknown")
	assert.False(t, resolveConnection(ctx, "Not A Name").Known, "an invalid custom name never reaches the store")
}

func TestWriteRunTextShowsTheBindingAndTheFix(t *testing.T) {
	var out bytes.Buffer
	require.NoError(t, writeRunText(&out, explain.Report{
		Decision: "deny", ChildLocation: "none", Containment: explain.Containment{Verdict: "not_applicable"},
		Binding:  &explain.BindingInfo{Source: "custom", Slots: []explain.SlotInfo{{Field: "token"}}},
		Rejected: []explain.Rejected{{Runtime: "placeholder", Why: "no_binding: x", Code: "no_binding", Fix: "keylatch connection add x --provider custom"}},
	}))
	assert.Contains(t, out.String(), "binding:      custom, 1 slot(s)")
	assert.Contains(t, out.String(), "fix: keylatch connection add x --provider custom")
}
