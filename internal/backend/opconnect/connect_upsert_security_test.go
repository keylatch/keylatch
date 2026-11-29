//go:build securitysuite

// Requires the securitysuite build tag; excluded from the ordinary
// go test ./... run. Run with: go test -tags securitysuite ./...
// Uses a fake http.RoundTripper only — no real Connect server is contacted.
package opconnect

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/keylatch/keylatch/internal/backend"
)

type stubRoundTripper func(*http.Request) (*http.Response, error)

func (f stubRoundTripper) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// Setting the same canonical path twice must update the one item, not create
// a duplicate.
func TestSecurityRegression_ConnectUpsert(t *testing.T) {
	creates, updates := 0, 0
	stored := ""
	c := &http.Client{Transport: stubRoundTripper(func(r *http.Request) (*http.Response, error) {
		reply := func(code int, body string) (*http.Response, error) {
			return &http.Response{StatusCode: code, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(body)), Request: r}, nil
		}
		switch {
		case r.Method == "POST":
			creates++
			stored = "first"
			return reply(201, "{}")
		case r.Method == "PUT":
			updates++
			return reply(200, "{}")
		case r.URL.Path == "/v1/vaults/audit/items":
			if stored == "" {
				return reply(200, "[]")
			}
			return reply(200, `[{"id":"i1","title":"default/ai/test/api_key"}]`)
		default:
			return reply(200, `{"id":"i1","title":"default/ai/test/api_key","fields":[{"purpose":"PASSWORD","value":"first"}]}`)
		}
	})}
	b, e := Open(Options{ConnectURL: "https://connect.invalid", Token: "synthetic", VaultID: "audit", HTTPClient: c})
	if e != nil {
		t.Fatal(e)
	}
	for _, v := range []string{"first", "replacement"} {
		if e = b.Set(context.Background(), "default/ai/test/api_key", []byte(v), backend.Meta{}); e != nil {
			t.Fatal(e)
		}
	}
	if creates != 1 || updates != 1 {
		t.Fatalf("setting same canonical path twice: %d creates, %d updates; want 1 create then 1 update", creates, updates)
	}
}
