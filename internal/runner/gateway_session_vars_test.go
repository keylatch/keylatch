package runner

import (
	"testing"

	"github.com/keylatch/keylatch/internal/registry"
)

// sdkEnvWant is the SDK base-URL variable and the one variable that holds the
// session token, for the providers whose SDK is known to honour the base URL.
// Every other template with SDK routes gets neither: a CLI that reads its key
// variable (gh and git read GITHUB_TOKEN) would send the token to the real host.
var sdkEnvWant = map[string]struct{ base, key string }{
	"openai":     {"OPENAI_BASE_URL", "OPENAI_API_KEY"},
	"anthropic":  {"ANTHROPIC_BASE_URL", "ANTHROPIC_API_KEY"},
	"openrouter": {"OPENROUTER_BASE_URL", "OPENROUTER_API_KEY"},
}

func TestGatewaySessionEnvForEverySDKTemplate(t *testing.T) {
	const jwt = "session-token-value"
	checked := 0
	for _, tmpl := range registry.List() {
		if !tmpl.HasSDKRoutes() {
			continue
		}
		checked++
		want := sdkEnvWant[tmpl.Provider]
		set := map[string]string{}
		for _, a := range GatewaySessionEnv(tmpl, "127.0.0.1:1", jwt).Set {
			set[a.Name] = a.Value
		}
		var carrying []string
		for name, v := range set {
			if v == jwt && name != "KEYLATCH_GATEWAY_TOKEN" {
				carrying = append(carrying, name)
			}
		}
		switch {
		case want.key == "" && len(carrying) != 0:
			t.Errorf("%s: token set in %v, want no key variable", tmpl.Provider, carrying)
		case want.key != "" && (len(carrying) != 1 || carrying[0] != want.key):
			t.Errorf("%s: token set in %v, want only %s", tmpl.Provider, carrying, want.key)
		}
		if _, ok := set[want.base]; want.base != "" && !ok {
			t.Errorf("%s: base URL variable %s is not set", tmpl.Provider, want.base)
		}
		if want.base == "" {
			for name := range set {
				if name != "KEYLATCH_GATEWAY_URL" && name != "KEYLATCH_GATEWAY_TOKEN" && name != "KEYLATCH_RUNTIME" {
					t.Errorf("%s: unexpected variable %s", tmpl.Provider, name)
				}
			}
		}
		// A declared secret that is not the auth secret is stripped and never set.
		for _, r := range tmpl.InjectionRules {
			if v, ok := set[r.EnvVar]; ok && r.EnvVar != want.key {
				t.Errorf("%s: %s must not be set (value %q)", tmpl.Provider, r.EnvVar, v)
			}
		}
	}
	if checked < 10 {
		t.Fatalf("only %d SDK templates checked", checked)
	}
	for provider := range sdkEnvWant {
		tmpl, err := registry.Get(provider)
		if err != nil || !tmpl.HasSDKRoutes() {
			t.Errorf("%s is expected to declare SDK routes", provider)
		}
	}
}

func TestGatewaySessionEnvFailsClosedWithoutAnAuthSecret(t *testing.T) {
	tmpl := registry.ConnectionTemplate{
		Provider: "openai",
		SecretFields: []registry.SecretField{
			{Name: "api_key", EnvVar: "OPENAI_API_KEY"},
			{Name: "org", EnvVar: "OPENAI_ORG"},
		},
		InjectionRules: []registry.InjectionRule{{EnvVar: "OPENAI_API_KEY", Source: "api_key"}, {EnvVar: "OPENAI_ORG", Source: "org"}},
		RuntimeSupport: registry.RuntimeSupport{SDKRoutes: true},
	}
	if _, ok := tmpl.AuthSecretField(); ok {
		t.Fatal("two secret fields and no slot must not name an auth secret")
	}
	for _, a := range GatewaySessionEnv(tmpl, "127.0.0.1:1", "tok").Set {
		if a.Value == "tok" && a.Name != "KEYLATCH_GATEWAY_TOKEN" {
			t.Fatalf("%s carries the token although the auth secret is unknown", a.Name)
		}
	}
}
