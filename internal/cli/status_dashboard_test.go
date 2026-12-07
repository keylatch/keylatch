package cli

import (
	"strings"
	"testing"

	"github.com/keylatch/keylatch/internal/registry"
)

func TestCCValidate_ReportsOverbroadScopeWarnings(t *testing.T) {
	cfgDir := ccEnv(t)
	tmpl := ccTemplate("ccscope", "https://api.example.invalid") + "overbroad_scopes:\n  - admin:all\n  - repo\n"
	ccWriteTemplate(t, cfgDir, "ccscope", tmpl)
	ccConnectNoTest(t, "ccscope", ccSecret("scope"))

	out, _, err := ccRun(t, "", "connection", "test", "--strict")
	if err != nil {
		t.Fatalf("validate: %v", err)
	}
	for _, want := range []string{"[WARN] admin:all: overbroad scope", "[WARN] repo: overbroad scope", "2 issue(s) found (0 error(s))"} {
		if !strings.Contains(out, want) {
			t.Errorf("validate output missing %q:\n%s", want, out)
		}
	}
}

func TestCCPrintConnectActionableError(t *testing.T) {
	cases := []struct {
		name    string
		sf      registry.SecretField
		docs    string
		want    []string
		notWant []string
	}{
		{
			name: "label env and docs",
			sf:   registry.SecretField{Name: "api_key", Label: "API Key", EnvVar: "ACME_KEY"},
			docs: "https://acme.example/keys",
			want: []string{
				`Error: acme requires a "API Key" field.`,
				"keylatch connection add acme\n",
				"ACME_KEY=<value> keylatch connection add acme --from-env",
				`printf '%s' "$KEY" | keylatch connection add acme -f api_key=@-`,
				"Get an API key at: https://acme.example/keys",
			},
		},
		{
			name:    "bare field",
			sf:      registry.SecretField{Name: "token"},
			want:    []string{`Error: acme requires a "token" field.`, "-f token=@-"},
			notWant: []string{"--from-env", "Get an API key"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c, out, errb := ccCmdBuffers()
			printConnectActionableError(c, "acme", tc.sf, registry.ConnectionTemplate{DocsURL: tc.docs})
			if out.Len() != 0 {
				t.Fatalf("stdout must stay empty: %q", out.String())
			}
			for _, w := range tc.want {
				if !strings.Contains(errb.String(), w) {
					t.Errorf("missing %q in:\n%s", w, errb.String())
				}
			}
			for _, w := range tc.notWant {
				if strings.Contains(errb.String(), w) {
					t.Errorf("unexpected %q in:\n%s", w, errb.String())
				}
			}
		})
	}
}
