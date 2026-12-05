package specgen

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/keylatch/keylatch/internal/appcatalog"
)

type fixture struct {
	key      string
	provider string
	title    string
	cats     []string
	spec     string
}

func runFixtures(t *testing.T, skip map[string]bool, fs ...fixture) ([]Entry, map[string]Row) {
	t.Helper()
	index := map[string]any{}
	specs := map[string]string{}
	for _, f := range fs {
		url := "https://specs.example.org/" + f.key + ".json"
		index[f.key] = map[string]any{
			"preferred": "1",
			"versions": map[string]any{"1": map[string]any{
				"swaggerUrl": url,
				"info": map[string]any{
					"title": f.title, "x-providerName": f.provider, "x-apisguru-categories": f.cats,
				},
			}},
		}
		specs[url] = f.spec
	}
	raw, err := json.Marshal(index)
	if err != nil {
		t.Fatal(err)
	}
	fetch := func(_ context.Context, _, u string) ([]byte, error) {
		s, ok := specs[u]
		if !ok {
			return nil, fmt.Errorf("no spec %s", u)
		}
		return []byte(s), nil
	}
	entries, rows, err := Run(context.Background(), raw, fetch, skip)
	if err != nil {
		t.Fatal(err)
	}
	byProvider := map[string]Row{}
	for _, r := range rows {
		byProvider[r.Provider] = r
	}
	return entries, byProvider
}

const swagger2Header = `{"swagger":"2.0","host":"api.acme.com","schemes":["https"],
 "securityDefinitions":{"k":{"type":"apiKey","in":"header","name":"X-Api-Key"}},"security":[{"k":[]}]}`

func TestSingleSpecCases(t *testing.T) {
	tests := []struct {
		name   string
		spec   string
		reason string // empty: emitted
		hosts  []string
		inject string
	}{
		{"swagger2 apiKey header", swagger2Header, "", []string{"api.acme.com"}, "header X-Api-Key {value}"},
		{"swagger2 without schemes", `{"swagger":"2.0","host":"api.acme.com",
			"securityDefinitions":{"k":{"type":"apiKey","in":"header","name":"X"}}}`, "no-https", nil, ""},
		{"oas3 bearer", `{"openapi":"3.0.1","servers":[{"url":"https://api.acme.com/v1"}],
			"components":{"securitySchemes":{"b":{"type":"http","scheme":"bearer"}}},"security":[{"b":[]}]}`,
			"", []string{"api.acme.com"}, "header Authorization Bearer {value}"},
		{"oas3 query key", `{"openapi":"3.0.1","servers":[{"url":"https://api.acme.com"}],
			"components":{"securitySchemes":{"q":{"type":"apiKey","in":"query","name":"api_key"}}}}`,
			"", []string{"api.acme.com"}, "query api_key "},
		{"templated server rejected", `{"openapi":"3.0.1","servers":[{"url":"https://{region}.acme.com"}],
			"components":{"securitySchemes":{"b":{"type":"http","scheme":"bearer"}}}}`, "no-fixed-host", nil, ""},
		{"port and userinfo rejected", `{"openapi":"3.0.1","servers":[{"url":"https://api.acme.com:8443"},{"url":"https://u:p@api.acme.com"}],
			"components":{"securitySchemes":{"b":{"type":"http","scheme":"bearer"}}}}`, "no-fixed-host", nil, ""},
		{"foreign domain dropped", `{"openapi":"3.0.1","servers":[{"url":"https://api.other.com"},{"url":"https://api.acme.com"}],
			"components":{"securitySchemes":{"b":{"type":"http","scheme":"bearer"}}}}`,
			"", []string{"api.acme.com"}, "header Authorization Bearer {value}"},
		{"sandbox host dropped", `{"openapi":"3.0.1","servers":[{"url":"https://sandbox.acme.com"},{"url":"https://api-staging.acme.com"}],
			"components":{"securitySchemes":{"b":{"type":"http","scheme":"bearer"}}}}`, "no-fixed-host", nil, ""},
		{"two schemes together", `{"openapi":"3.0.1","servers":[{"url":"https://api.acme.com"}],
			"components":{"securitySchemes":{"a":{"type":"apiKey","in":"header","name":"X-A"},"b":{"type":"apiKey","in":"header","name":"X-B"}}},
			"security":[{"a":[],"b":[]}]}`, "multi-credential", nil, ""},
		{"authorization without hint", `{"swagger":"2.0","host":"api.acme.com","schemes":["https"],
			"securityDefinitions":{"k":{"type":"apiKey","in":"header","name":"Authorization","description":"your key"}}}`,
			"authorization-format-unknown", nil, ""},
		{"authorization with bearer hint", `{"swagger":"2.0","host":"api.acme.com","schemes":["https"],
			"securityDefinitions":{"k":{"type":"apiKey","in":"header","name":"authorization","description":"Use a Bearer token"}}}`,
			"", []string{"api.acme.com"}, "header authorization Bearer {value}"},
		{"authorization with token hint", `{"swagger":"2.0","host":"api.acme.com","schemes":["https"],
			"securityDefinitions":{"k":{"type":"apiKey","in":"header","name":"Authorization","description":"Authorization: Token <key>"}}}`,
			"", []string{"api.acme.com"}, "header Authorization Token {value}"},
		{"oauth only", `{"swagger":"2.0","host":"api.acme.com","schemes":["https"],
			"securityDefinitions":{"o":{"type":"oauth2"}}}`, "oauth-or-basic-only", nil, ""},
		{"no auth declared", `{"swagger":"2.0","host":"api.acme.com","schemes":["https"]}`, "no-auth-declared", nil, ""},
		{"two header options ambiguous", `{"swagger":"2.0","host":"api.acme.com","schemes":["https"],
			"securityDefinitions":{"a":{"type":"apiKey","in":"header","name":"X-A"},"b":{"type":"apiKey","in":"header","name":"X-B"}},
			"security":[{"a":[]},{"b":[]}]}`, "ambiguous-auth", nil, ""},
		{"header preferred over query", `{"swagger":"2.0","host":"api.acme.com","schemes":["https"],
			"securityDefinitions":{"a":{"type":"apiKey","in":"header","name":"X-A"},"q":{"type":"apiKey","in":"query","name":"key"}},
			"security":[{"a":[]},{"q":[]}]}`, "", []string{"api.acme.com"}, "header X-A {value}"},
		{"forbidden header", `{"swagger":"2.0","host":"api.acme.com","schemes":["https"],
			"securityDefinitions":{"c":{"type":"apiKey","in":"header","name":"Cookie"}}}`, "invalid-injection", nil, ""},
		{"cookie key unusable", `{"swagger":"2.0","host":"api.acme.com","schemes":["https"],
			"securityDefinitions":{"c":{"type":"apiKey","in":"cookie","name":"sid"}}}`, "oauth-or-basic-only", nil, ""},
		{"undeclared security in operation needs two", `{"swagger":"2.0","host":"api.acme.com","schemes":["https"],
			"securityDefinitions":{"a":{"type":"apiKey","in":"header","name":"X-A"},"b":{"type":"basic"}},
			"paths":{"/x":{"get":{"security":[{"a":[],"b":[]}]}}}}`, "multi-credential", nil, ""},
		{"not json", `<html>`, "bad-spec", nil, ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			entries, rows := runFixtures(t, nil, fixture{key: "acme.com", provider: "acme.com", title: "Acme API", spec: tc.spec})
			row := rows["acme.com"]
			if tc.reason != "" {
				if row.Status != "skipped" || row.Reason != tc.reason || len(entries) != 0 {
					t.Fatalf("row = %+v, entries = %d; want skipped %q", row, len(entries), tc.reason)
				}
				return
			}
			if row.Status != "emitted" || len(entries) != 1 {
				t.Fatalf("row = %+v, entries = %d; want emitted", row, len(entries))
			}
			e := entries[0]
			got := fmt.Sprintf("%s %s %s", e.Inject.Kind, e.Inject.Name, e.Inject.Format)
			if got != tc.inject || strings.Join(e.Hosts, ",") != strings.Join(tc.hosts, ",") {
				t.Fatalf("entry = %+v", e)
			}
			if e.App != "acme" || e.Name != "Acme" || e.Verified || e.KeyURL != "https://acme.com/" || e.Source != "https://specs.example.org/acme.com.json" {
				t.Fatalf("entry = %+v", e)
			}
		})
	}
}

func TestExcludedAndInvalidProviders(t *testing.T) {
	for _, p := range []string{"googleapis.com", "azure.com", "amazonaws.com", "microsoft.com", "windows.net", "graph.microsoft.com", "acme.local", "has space.com"} {
		_, rows := runFixtures(t, nil, fixture{key: p + ":x", provider: p, spec: swagger2Header})
		if r := rows[p]; r.Status != "skipped" || (r.Reason != "excluded-provider" && r.Reason != "bad-provider") {
			t.Errorf("%s: %+v", p, r)
		}
	}
}

func TestProviderGrouping(t *testing.T) {
	spec := func(host, key string) string {
		return fmt.Sprintf(`{"swagger":"2.0","host":%q,"schemes":["https"],
			"securityDefinitions":{"k":{"type":"apiKey","in":"header","name":%q}},"security":[{"k":[]}]}`, host, key)
	}
	t.Run("agree: union with primary first", func(t *testing.T) {
		entries, rows := runFixtures(t, nil,
			fixture{key: "acme.com:a", provider: "acme.com", title: "A API", cats: []string{"payment", "email"}, spec: spec("api.acme.com", "X-K")},
			fixture{key: "acme.com:b", provider: "acme.com", title: "B API", spec: spec("b.acme.com", "X-K")},
			fixture{key: "acme.com:c", provider: "acme.com", title: "C API", spec: spec("b.acme.com", "X-K")},
		)
		if rows["acme.com"].Status != "emitted" || len(entries) != 1 {
			t.Fatalf("%+v", rows)
		}
		e := entries[0]
		if strings.Join(e.Hosts, ",") != "b.acme.com,api.acme.com" {
			t.Errorf("hosts = %v", e.Hosts)
		}
		if e.Name != "Acme" || e.Category != "email" || e.Source != "https://specs.example.org/acme.com:a.json" {
			t.Errorf("entry = %+v", e)
		}
	})
	t.Run("disagree", func(t *testing.T) {
		entries, rows := runFixtures(t, nil,
			fixture{key: "acme.com:a", provider: "acme.com", spec: spec("api.acme.com", "X-K")},
			fixture{key: "acme.com:b", provider: "acme.com", spec: spec("api.acme.com", "X-Other")},
		)
		if len(entries) != 0 || rows["acme.com"].Reason != "services-disagree" {
			t.Fatalf("%+v", rows)
		}
	})
	t.Run("too many hosts", func(t *testing.T) {
		var fs []fixture
		for i := 0; i < 9; i++ {
			fs = append(fs, fixture{key: fmt.Sprintf("acme.com:s%d", i), provider: "acme.com", spec: spec(fmt.Sprintf("h%d.acme.com", i), "X-K")})
		}
		_, rows := runFixtures(t, nil, fs...)
		if rows["acme.com"].Reason != "too-many-hosts" {
			t.Fatalf("%+v", rows)
		}
	})
	t.Run("partial coverage reported", func(t *testing.T) {
		entries, rows := runFixtures(t, nil,
			fixture{key: "acme.com:a", provider: "acme.com", spec: spec("api.acme.com", "X-K")},
			fixture{key: "acme.com:b", provider: "acme.com", spec: `{"swagger":"2.0","host":"api.acme.com","schemes":["https"]}`},
		)
		if len(entries) != 1 || rows["acme.com"].Reason != "1 of 2 specs usable" {
			t.Fatalf("%+v", rows)
		}
	})
}

func TestIDCollisionAndSkipList(t *testing.T) {
	entries, rows := runFixtures(t, map[string]bool{"covered": true},
		fixture{key: "acme.com", provider: "acme.com", title: "Acme API", spec: swagger2Header},
		fixture{key: "acme.io", provider: "acme.io", title: "Acme IO", spec: strings.ReplaceAll(swagger2Header, "acme.com", "acme.io")},
		fixture{key: "covered.com", provider: "covered.com", spec: strings.ReplaceAll(swagger2Header, "acme.com", "covered.com")},
	)
	if len(entries) != 2 || entries[0].App != "acme" || entries[1].App != "acme-io" {
		t.Fatalf("entries = %+v", entries)
	}
	if entries[1].Name != "Acme IO" {
		t.Errorf("name = %q", entries[1].Name)
	}
	if r := rows["covered.com"]; r.Reason != "already-covered" {
		t.Errorf("row = %+v", r)
	}
}

func TestOutputValidatesAsCatalog(t *testing.T) {
	entries, _ := runFixtures(t, nil,
		fixture{key: "acme.com", provider: "acme.com", title: "Acme & <Co> API", cats: []string{"machine_learning"}, spec: swagger2Header},
	)
	var buf bytes.Buffer
	if err := WriteCategory(&buf, entries); err != nil {
		t.Fatal(err)
	}
	line := buf.String()
	want := `{"app":"acme","name":"Acme & <Co>","category":"ai","hosts":["api.acme.com"],"inject":{"kind":"header","name":"X-Api-Key","format":"{value}"},"key_url":"https://acme.com/","source":"https://specs.example.org/acme.com.json","verified":false}` + "\n"
	if line != want {
		t.Fatalf("got  %s\nwant %s", line, want)
	}
	if _, err := appcatalog.Load([]appcatalog.File{{Name: "ai.jsonl", Data: buf.Bytes()}}, nil); err != nil {
		t.Fatal(err)
	}
}

func TestKeyURLPrefersProviderDomain(t *testing.T) {
	cands := []string{"http://acme.com/x", "https://evil.example/keys", "https://user@acme.com/", "https://dash.acme.com/keys"}
	if got := keyURL(cands, "acme.com"); got != "https://dash.acme.com/keys" {
		t.Errorf("got %q", got)
	}
	if got := keyURL(cands[:2], "acme.com"); got != "https://acme.com/" {
		t.Errorf("got %q", got)
	}
}
