package runner

import (
	"sort"
	"strings"
	"testing"

	"github.com/keylatch/keylatch/internal/registry"
)

// The session token goes only into the variable of the auth secret, never into
// a webhook or signing secret.
func TestGatewaySessionEnvPutsTheTokenOnlyInTheAuthSecretVariable(t *testing.T) {
	const jwt = "session-token-value"
	cases := map[string]struct {
		want []string // variables that carry the token besides KEYLATCH_GATEWAY_TOKEN
		not  []string // declared variables that must not
	}{
		"github": {want: []string{"GITHUB_TOKEN"}, not: []string{"GITHUB_WEBHOOK_SECRET"}},
		"slack":  {want: []string{"SLACK_BOT_TOKEN"}, not: []string{"SLACK_SIGNING_SECRET"}},
		"openai": {want: []string{"OPENAI_API_KEY"}},
	}
	for provider, c := range cases {
		tmpl, err := registry.Get(provider)
		if err != nil {
			t.Fatalf("%s: %v", provider, err)
		}
		if !tmpl.HasSDKRoutes() {
			t.Fatalf("%s: expected SDK routes", provider)
		}
		var got []string
		for _, a := range GatewaySessionEnv(tmpl, "127.0.0.1:1", jwt).Set {
			if a.Value == jwt && a.Name != "KEYLATCH_GATEWAY_TOKEN" {
				got = append(got, a.Name)
			}
		}
		sort.Strings(got)
		if strings.Join(got, ",") != strings.Join(c.want, ",") {
			t.Errorf("%s: token set in %v, want %v", provider, got, c.want)
		}
		for _, n := range c.not {
			for _, a := range GatewaySessionEnv(tmpl, "127.0.0.1:1", jwt).Set {
				if a.Name == n {
					t.Errorf("%s: %s must not be set", provider, n)
				}
			}
		}
	}
}
