package sbxhelper

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

const secretValue = "gho_SECRET_TOKEN_VALUE"

func gatewayReplying(t *testing.T, status int, body string) (string, *int) {
	t.Helper()
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		if r.Method != http.MethodPost || r.URL.Path != "/mint/github" || r.Header.Get("Authorization") != "Bearer gw-token" {
			w.WriteHeader(http.StatusTeapot)
			return
		}
		var req map[string]string
		_ = json.NewDecoder(r.Body).Decode(&req)
		if req["repository"] != "octo/app" || len(req) != 1 {
			w.WriteHeader(http.StatusTeapot)
			return
		}
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)
	return srv.URL + "/mint/github", &calls
}

var grant = Grant{Repository: "octo/app", Token: "gw-token"}

func TestFetchReturnsOnlyTheToken(t *testing.T) {
	ep, _ := gatewayReplying(t, 200, `{"token":"`+secretValue+`","expires_at":"x","repository":"octo/app","permissions":{"contents":"write"}}`)
	got, err := Fetch(context.Background(), nil, ep, "box", grant)
	if err != nil || got != secretValue {
		t.Fatalf("got %q, %v", got, err)
	}
}

func TestFetchFailuresSayWhatToRunAndHoldNoValue(t *testing.T) {
	cases := []struct {
		name   string
		status int
		body   string
		kind   Kind
		run    string
	}{
		{"expired", 401, `{"error":"token_invalid","message":"` + secretValue + `"}`, KindPass, "keylatch setup sbx box"},
		{"no token", 401, `{"error":"missing_token"}`, KindPass, "keylatch setup sbx box"},
		{"no github connection", 401, `{"error":"credential_not_found"}`, KindOther, "keylatch doctor"},
		{"policy", 403, `{"error":"mint_denied","message":"` + secretValue + `"}`, KindPolicy, "keylatch gateway status"},
		{"not served", 404, `not found ` + secretValue, KindPolicy, "keylatch gateway status"},
		{"github down", 502, `{"error":"mint_failed"}`, KindOther, "keylatch doctor"},
		{"audit down", 503, `{"error":"audit_unavailable"}`, KindOther, "keylatch doctor"},
		{"other repository back", 200, `{"token":"` + secretValue + `","repository":"octo/other"}`, KindOther, "keylatch doctor"},
		{"no token back", 200, `{"repository":"octo/app"}`, KindOther, "keylatch doctor"},
		{"white space in token", 200, `{"token":"a b","repository":"octo/app"}`, KindOther, "keylatch doctor"},
		{"not json", 200, secretValue, KindOther, "keylatch doctor"},
	}
	for _, c := range cases {
		ep, _ := gatewayReplying(t, c.status, c.body)
		got, err := Fetch(context.Background(), nil, ep, "box", grant)
		f, ok := err.(*Failure)
		if !ok {
			t.Errorf("%s: err = %v", c.name, err)
			continue
		}
		if got != "" || f.Kind != c.kind || !strings.Contains(f.Reason, "Run: "+c.run) {
			t.Errorf("%s: got %q kind %d reason %q", c.name, got, f.Kind, f.Reason)
		}
		if strings.Contains(f.Reason, secretValue) || strings.Contains(f.Reason, "gw-token") {
			t.Errorf("%s: reason holds a value: %q", c.name, f.Reason)
		}
	}
}

func TestFetchWithTheGatewayDown(t *testing.T) {
	srv := httptest.NewServer(http.NotFoundHandler())
	ep := srv.URL + "/mint/github"
	srv.Close()
	got, err := Fetch(context.Background(), nil, ep, "box", grant)
	f, ok := err.(*Failure)
	if !ok || got != "" || f.Kind != KindGateway || !strings.Contains(f.Reason, "keylatch gateway up") {
		t.Fatalf("got %q, %v", got, err)
	}
}

func TestFetchDoesNotFollowARedirect(t *testing.T) {
	other := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Error("the redirect was followed") }))
	t.Cleanup(other.Close)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL, http.StatusTemporaryRedirect)
	}))
	t.Cleanup(srv.Close)
	if _, err := Fetch(context.Background(), nil, srv.URL, "box", grant); err == nil {
		t.Fatal("a redirect answered a mint")
	}
}

func TestEndpointIsLoopbackOnly(t *testing.T) {
	for _, ok := range []string{"127.0.0.1:7878", "[::1]:7878"} {
		if _, err := Endpoint(ok); err != nil {
			t.Errorf("%s: %v", ok, err)
		}
	}
	for _, bad := range []string{"10.0.2.2:7878", "0.0.0.0:7878", "localhost:7878", "example.com:7878", ":7878", "7878", ""} {
		if _, err := Endpoint(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestWriteMakesAPrivateFolderAndAScriptWithNoSecret(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the helper folder and script are for Linux and macOS")
	}
	root := t.TempDir()
	dir := Dir(root, "box")
	helper, err := Write(dir, Grant{Repository: "octo/app", Token: secretValue}, "/usr/local/bin/keylatch")
	if err != nil {
		t.Fatal(err)
	}
	mode := func(p string) os.FileMode {
		st, err := os.Stat(p)
		if err != nil {
			t.Fatal(err)
		}
		return st.Mode().Perm()
	}
	if mode(dir) != 0o700 || mode(helper) != 0o700 || mode(filepath.Join(dir, GrantFile)) != 0o600 {
		t.Fatalf("modes: dir %o helper %o grant %o", mode(dir), mode(helper), mode(filepath.Join(dir, GrantFile)))
	}
	script, _ := os.ReadFile(helper)
	if strings.Contains(string(script), secretValue) || !strings.Contains(string(script), "exec /usr/local/bin/keylatch sbx-credential "+dir+"\n") {
		t.Fatalf("script: %s", script)
	}
	if cmd, err := Command(helper); err != nil || cmd != helper {
		t.Fatalf("command %q, %v", cmd, err)
	}
	got, err := Read(dir, "box")
	if err != nil || got.Token != secretValue || got.Repository != "octo/app" {
		t.Fatalf("read %+v, %v", got, err)
	}
}

func TestReadRefusesAFileOthersCouldReadOrAnythingOdd(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the helper folder and script are for Linux and macOS")
	}
	dir := Dir(t.TempDir(), "box")
	if _, err := Write(dir, Grant{Repository: "octo/app", Token: secretValue}, "/bin/keylatch"); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, GrantFile)
	for _, m := range []os.FileMode{0o640, 0o604, 0o644} {
		if err := os.Chmod(path, m); err != nil {
			t.Fatal(err)
		}
		if _, err := Read(dir, "box"); err == nil {
			t.Errorf("mode %o accepted", m)
		}
	}
	_ = os.Chmod(path, 0o600)
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	real := filepath.Join(t.TempDir(), "elsewhere")
	if err := os.WriteFile(real, []byte(`{"repository":"octo/app","token":"x"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(real, path); err != nil {
		t.Fatal(err)
	}
	if _, err := Read(dir, "box"); err == nil {
		t.Error("a symlink was followed")
	}
	_ = os.Remove(path)
	if err := os.WriteFile(path, []byte(`{"repository":"octo/app"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Read(dir, "box"); err == nil {
		t.Error("a grant without a token was accepted")
	}
	if _, err := Read(filepath.Join(t.TempDir(), "none"), "none"); err == nil || !strings.Contains(err.Error(), "keylatch setup sbx none") {
		t.Errorf("missing grant: %v", err)
	}
}

func TestWriteRefusesPathsThatNeedQuoting(t *testing.T) {
	root := t.TempDir()
	g := Grant{Repository: "octo/app", Token: "t"}
	for _, bin := range []string{"/bin/key latch", "/bin/key;latch", "relative/keylatch", "/bin/$(x)", "/bin/a\nb"} {
		if _, err := Write(Dir(root, "box"), g, bin); err == nil {
			t.Errorf("binary %q accepted", bin)
		}
	}
	if _, err := Write(Dir(filepath.Join(root, "has space"), "box"), g, "/bin/keylatch"); err == nil {
		t.Error("a folder with a space was accepted")
	}
	if _, err := Write(Dir(root, "box"), Grant{}, "/bin/keylatch"); err == nil {
		t.Error("an empty grant was accepted")
	}
	if _, err := Command("/tmp/a b"); err == nil {
		t.Error("command with a space")
	}
}

func TestValidName(t *testing.T) {
	for _, ok := range []string{"box", "my-sandbox", "a.b_c", "A1"} {
		if !ValidName(ok) {
			t.Errorf("%q refused", ok)
		}
	}
	for _, bad := range []string{"", "-x", ".x", "a/b", "a b", "../x", "a;b", strings.Repeat("a", 64)} {
		if ValidName(bad) {
			t.Errorf("%q accepted", bad)
		}
	}
}
