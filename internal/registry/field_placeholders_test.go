package registry

import (
	"regexp"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func fieldPlaceholderTemplate() ConnectionTemplate {
	return ConnectionTemplate{
		Provider:     "acme",
		SecretFields: []SecretField{{Name: "k"}, {Name: "token"}},
		Hosts:        []string{"api.acme.test"},
		Slots: []Slot{
			{Field: "k", In: SlotHeader, Name: "x-key", Hosts: []string{"api.acme.test"}},
			{Field: "token", In: SlotHeader, Name: "Authorization", Scheme: "Bearer", Hosts: []string{"api.acme.test"}},
		},
		PlaceholderShape: PlaceholderShape{Prefix: "ak_", MinLength: 16},
		FieldPlaceholders: map[string]FieldPlaceholder{
			"token": {PlaceholderShape: PlaceholderShape{Prefix: "tok_", MinLength: 32}, OptIn: true},
		},
		EnvClass: EnvClassSpec{Default: EnvProd},
	}
}

func TestBindingShapeForAndOptIn(t *testing.T) {
	b, ok := fieldPlaceholderTemplate().Binding()
	require.True(t, ok)
	assert.Equal(t, PlaceholderShape{Prefix: "tok_", MinLength: 32}, b.ShapeFor("token"))
	assert.Equal(t, PlaceholderShape{Prefix: "ak_", MinLength: 16}, b.ShapeFor("k"))
	assert.Equal(t, b.Shape, b.ShapeFor("unknown"))
	assert.True(t, b.OptIn("token"))
	assert.False(t, b.OptIn("k"))
	assert.False(t, b.OptIn("unknown"))
}

func TestValidateBindings_FieldPlaceholders(t *testing.T) {
	require.NoError(t, ValidateBindings(fieldPlaceholderTemplate()))

	cases := map[string]func(*ConnectionTemplate){
		"unknown field": func(c *ConnectionTemplate) {
			c.FieldPlaceholders["nope"] = FieldPlaceholder{PlaceholderShape: PlaceholderShape{MinLength: 8}}
		},
		"min_length below prefix": func(c *ConnectionTemplate) {
			c.FieldPlaceholders["token"] = FieldPlaceholder{PlaceholderShape: PlaceholderShape{Prefix: "tok_long_", MinLength: 4}}
		},
	}
	for name, mut := range cases {
		c := fieldPlaceholderTemplate()
		mut(&c)
		assert.Error(t, ValidateBindings(c), name)
	}
}

func TestFieldPlaceholdersParseFromYAML(t *testing.T) {
	y := strings.Replace(bareTemplate, "%s", "acme", 1) + `
hosts: ["api.acme.test"]
slots:
  - field: api_key
    in: header
    name: Authorization
    scheme: Bearer
    hosts: ["api.acme.test"]
field_placeholders:
  api_key:
    prefix: "pre_"
    min_length: 20
    opt_in: true
`
	require.NoError(t, ValidateTemplateBytes([]byte(y)))
	bad := strings.Replace(y, "opt_in: true", "opt_in: true\n    other: 1", 1)
	assert.Error(t, ValidateTemplateBytes([]byte(bad)))
}

func TestAnthropicSetupTokenIsAnOptInField(t *testing.T) {
	tmpl, err := Get("anthropic")
	require.NoError(t, err)
	b, ok := tmpl.Binding()
	require.True(t, ok)

	assert.True(t, b.OptIn("oauth_token"))
	assert.False(t, b.OptIn("api_key"))
	shape := b.ShapeFor("oauth_token")
	assert.Equal(t, "sk"+"-ant-oat01-", shape.Prefix)
	assert.Equal(t, 108, shape.MinLength)
	assert.Equal(t, "sk"+"-ant-api03-", b.ShapeFor("api_key").Prefix)

	slots := b.SlotsFor("oauth_token", "api.anthropic.com:443")
	require.Len(t, slots, 1)
	assert.Equal(t, SlotHeader, slots[0].In)
	assert.Equal(t, "Authorization", slots[0].Name)
	assert.Equal(t, "Bearer", slots[0].Scheme)

	// The stored-credential paths never see the setup token.
	assert.NotContains(t, tmpl.EnvMappings, "oauth_token")
	for _, r := range tmpl.InjectionRules {
		assert.NotEqual(t, "oauth_token", r.Source)
	}

	// Redaction covers a setup token.
	token := shape.Wrap("klph_abc")
	covered := false
	for _, r := range tmpl.Redaction {
		if regexp.MustCompile(r.Pattern).MatchString(token) {
			covered = true
		}
	}
	assert.True(t, covered, "the template's redaction pattern must match %q", token)
}
