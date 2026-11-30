package cli

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/keylatch/keylatch/internal/llmcontext"
)

// ccUpstream is an httptest provider API that records the Authorization
// header of each request and answers with status.
type ccUpstream struct {
	srv    *httptest.Server
	mu     sync.Mutex
	auths  []string
	paths  []string
	status int
	body   string
}

func ccNewUpstream(t *testing.T) *ccUpstream {
	t.Helper()
	u := &ccUpstream{status: http.StatusOK, body: `{"data":[{"id":"m1"}]}`}
	u.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u.mu.Lock()
		u.auths = append(u.auths, r.Header.Get("Authorization"))
		u.paths = append(u.paths, r.URL.RequestURI())
		status, body := u.status, u.body
		u.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(u.srv.Close)
	return u
}

func (u *ccUpstream) seen() ([]string, []string) {
	u.mu.Lock()
	defer u.mu.Unlock()
	return append([]string(nil), u.auths...), append([]string(nil), u.paths...)
}

// ccProvider installs a local template named name targeting a fresh upstream.
func ccProvider(t *testing.T, name string) *ccUpstream {
	t.Helper()
	cfgDir := ccEnv(t)
	up := ccNewUpstream(t)
	ccWriteTemplate(t, cfgDir, name, ccTemplate(name, up.srv.URL))
	return up
}

func ccVaultGet(t *testing.T, path string) (string, error) {
	t.Helper()
	st := newDispatchedStore(loadCLIConfig(nil), llmcontext.DefaultLookup)
	v, _, err := st.Get(context.Background(), path)
	return string(v), err
}

func ccAssertNoLeak(t *testing.T, secret string, outputs ...string) {
	t.Helper()
	for _, o := range outputs {
		if strings.Contains(o, secret) {
			t.Fatalf("secret value leaked into output: %q", o)
		}
	}
}

func TestCCConnect_JSONSuccess(t *testing.T) {
	up := ccProvider(t, "ccjson")
	secret := ccSecret("json")

	out, errOut, err := ccRun(t, secret, "connection", "add", "ccjson", "--stdin-field", "api_key", "--json")
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	var res struct {
		Connection map[string]any `json:"connection"`
		TestResult struct {
			Status     string `json:"status"`
			StatusCode int    `json:"status_code"`
		} `json:"test_result"`
	}
	if err := json.Unmarshal([]byte(out), &res); err != nil {
		t.Fatalf("connect --json output: %v (%q)", err, out)
	}
	if res.Connection["provider"] != "ccjson" || res.TestResult.Status != "connected" || res.TestResult.StatusCode != 200 {
		t.Fatalf("connect --json = %s", out)
	}
	ccAssertNoLeak(t, secret, out, errOut)
	if auths, _ := up.seen(); len(auths) != 1 || auths[0] != "Bearer "+secret {
		t.Fatalf("upstream auth = %q", auths)
	}
}

func TestCCConnect_FromEnvReadsTemplateEnvVar(t *testing.T) {
	up := ccProvider(t, "ccenv")
	secret := ccSecret("env")
	t.Setenv("CC_CCENV_KEY", secret)

	out, errOut, err := ccRun(t, "", "connection", "add", "ccenv", "--from-env", "--non-interactive")
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	if !strings.Contains(out, "connection verified") {
		t.Fatalf("stdout = %q", out)
	}
	ccAssertNoLeak(t, secret, out, errOut)
	if auths, _ := up.seen(); len(auths) != 1 || auths[0] != "Bearer "+secret {
		t.Fatalf("env value not injected upstream: %q", auths)
	}
}

func TestCCConnect_ProviderRefStoresURIVerbatim(t *testing.T) {
	ccProvider(t, "ccref")
	uri := "op://Private/ccref-item/credential"

	out, _, err := ccRun(t, "", "connection", "add", "ccref", "--provider-ref", "api_key="+uri, "--no-test")
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	if !strings.Contains(out, "stored (connection test skipped)") {
		t.Fatalf("stdout = %q", out)
	}
	if got, err := ccVaultGet(t, "default/ai/ccref/api_key"); err != nil || got != uri {
		t.Fatalf("stored = %q, %v; want the reference URI, not a resolved value", got, err)
	}
}

func TestCCConnectCustom_PipedValue(t *testing.T) {
	ccEnv(t)
	secret := ccSecret("custom")

	cases := []struct {
		name      string
		fieldLine string
		wantField string
	}{
		{"default field", "", "api_key"},
		{"named field", "token", "token"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ccScriptLines(t, "my-svc", tc.fieldLine)
			out, errOut, err := ccRun(t, secret+"\n", "connection", "add", "--custom")
			if err != nil {
				t.Fatalf("connect custom: %v (stderr %q)", err, errOut)
			}
			if !strings.Contains(out, "Connected: custom/my-svc ("+tc.wantField+" saved)") {
				t.Fatalf("stdout = %q", out)
			}
			ccAssertNoLeak(t, secret, out, errOut)
			if got, err := ccVaultGet(t, "default/custom/my-svc/"+tc.wantField); err != nil || got != secret {
				t.Fatalf("stored = %q, %v", got, err)
			}
			meta, err := ccVaultGet(t, "default/custom/my-svc/meta")
			if err != nil {
				t.Fatalf("meta missing: %v", err)
			}
			var conn struct {
				Provider string   `json:"provider"`
				Fields   []string `json:"fields"`
				Status   string   `json:"status"`
			}
			if err := json.Unmarshal([]byte(meta), &conn); err != nil {
				t.Fatalf("meta json: %v", err)
			}
			if conn.Provider != "my-svc" || conn.Status != "untested" || len(conn.Fields) != 1 || conn.Fields[0] != tc.wantField {
				t.Fatalf("meta = %+v", conn)
			}
			ccAssertNoLeak(t, secret, meta)
		})
	}
}
