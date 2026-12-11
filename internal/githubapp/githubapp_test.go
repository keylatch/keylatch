package githubapp

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/keylatch/keylatch/internal/broker/strategies"
	"github.com/keylatch/keylatch/internal/githubapp/githubapptest"
)

func cfg(f *githubapptest.Fake) Config {
	return Config{WebBase: f.URL, APIBase: f.URL, PollEvery: 10 * time.Millisecond, Open: f.Open}
}

func installed(f *githubapptest.Fake, in githubapptest.Install) func() {
	return func() { f.AddInstall(in) }
}

func noKeyIn(t *testing.T, where string, texts ...string) {
	t.Helper()
	for _, s := range texts {
		for _, secret := range []string{"PRIVATE KEY", githubapptest.ClientSecret, githubapptest.WebhookSecret} {
			if strings.Contains(s, secret) {
				t.Fatalf("%s holds %q", where, secret)
			}
		}
	}
}

func TestPersonalAccountConnects(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	f := githubapptest.New(t)
	f.OnInstalled = installed(f, githubapptest.Install{ID: 7, Login: "Octo", Repos: []string{"Octo/app", "Octo/tools"}})
	res, err := Create(context.Background(), cfg(f))
	if err != nil {
		t.Fatal(err)
	}
	defer res.Zero()
	if res.AppID != "4242" || res.Slug != githubapptest.Slug || string(res.Key) != f.PEM {
		t.Fatalf("result = %+v", res)
	}
	if len(res.Installations) != 1 || res.Installations[0].Owner != "octo" || len(res.Installations[0].Repos) != 2 {
		t.Fatalf("installations = %+v", res.Installations)
	}
	if f.PostedPath != "/settings/apps/new" {
		t.Fatalf("posted to %s", f.PostedPath)
	}
	m := f.Manifest
	if m["public"] != false || m["default_permissions"] == nil {
		t.Fatalf("manifest = %v", m)
	}
	perms := m["default_permissions"].(map[string]any)
	if len(perms) != 3 || perms["contents"] != "write" || perms["pull_requests"] != "write" || perms["metadata"] != "read" {
		t.Fatalf("permissions = %v", perms)
	}
	for _, k := range []string{"hook_attributes", "default_events", "setup_url", "callback_urls"} {
		if _, ok := m[k]; ok {
			t.Errorf("manifest has %s", k)
		}
	}
	if !strings.HasPrefix(m["redirect_url"].(string), "http://127.0.0.1:") {
		t.Fatalf("redirect_url = %v", m["redirect_url"])
	}
	// Nothing was written anywhere in the home folder.
	_ = filepath.WalkDir(home, func(p string, d os.DirEntry, _ error) error {
		if !d.IsDir() {
			t.Errorf("wrote %s", p)
		}
		return nil
	})
}

func TestOrganizationOwnsTheApp(t *testing.T) {
	f := githubapptest.New(t)
	f.OwnerLogin = "acme"
	f.OnInstalled = installed(f, githubapptest.Install{ID: 9, Login: "acme", Repos: []string{"acme/api"}})
	cfg := cfg(f)
	cfg.Org = "acme"
	res, err := Create(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	res.Zero()
	if f.PostedPath != "/organizations/acme/settings/apps/new" {
		t.Fatalf("posted to %s", f.PostedPath)
	}
}

func TestInvalidOrganizationNeverStarts(t *testing.T) {
	cfg := Config{Org: "../evil"}
	if _, err := Create(context.Background(), cfg); err == nil {
		t.Fatal("accepted")
	}
}

func TestWrongStateIsRefusedAndTheRightOneStillWorks(t *testing.T) {
	f := githubapptest.New(t)
	f.WrongStateFirst = true
	f.OnInstalled = installed(f, githubapptest.Install{ID: 7, Login: "octo", Repos: []string{"octo/app"}})
	res, err := Create(context.Background(), cfg(f))
	if err != nil {
		t.Fatal(err)
	}
	res.Zero()
	<-f.Done
	if len(f.CallbackStatus) != 2 || f.CallbackStatus[0] != http.StatusForbidden || f.CallbackStatus[1] != http.StatusFound {
		t.Fatalf("callback statuses = %v", f.CallbackStatus)
	}
}

func TestReplayedCallbackIsRefused(t *testing.T) {
	f := githubapptest.New(t)
	f.Replay = true
	f.OnInstalled = installed(f, githubapptest.Install{ID: 7, Login: "octo", Repos: []string{"octo/app"}})
	res, err := Create(context.Background(), cfg(f))
	if err != nil {
		t.Fatal(err)
	}
	res.Zero()
	<-f.Done
	// The replay races the end of the run: if the listener is already gone
	// the visit fails, which also refuses it.
	for _, c := range f.CallbackStatus[1:] {
		if c != http.StatusForbidden {
			t.Fatalf("replay got %d", c)
		}
	}
}

func TestNothingComesBackTimesOut(t *testing.T) {
	f := githubapptest.New(t)
	f.NoCallback = true
	cfg := cfg(f)
	cfg.Timeout = 200 * time.Millisecond
	_, err := Create(context.Background(), cfg)
	if !errors.Is(err, ErrTimeout) {
		t.Fatalf("err = %v", err)
	}
}

func TestNotInstalledTimesOut(t *testing.T) {
	f := githubapptest.New(t)
	cfg := cfg(f)
	cfg.Timeout = 300 * time.Millisecond
	_, err := Create(context.Background(), cfg)
	if !errors.Is(err, ErrNotInstalled) {
		t.Fatalf("err = %v", err)
	}
}

func TestCancelledByThePerson(t *testing.T) {
	f := githubapptest.New(t)
	f.NoCallback = true
	ctx, cancel := context.WithCancel(context.Background())
	go func() { time.Sleep(100 * time.Millisecond); cancel() }()
	_, err := Create(ctx, cfg(f))
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v", err)
	}
}

func TestNoRepositories(t *testing.T) {
	f := githubapptest.New(t)
	f.OnInstalled = installed(f, githubapptest.Install{ID: 7, Login: "octo"})
	_, err := Create(context.Background(), cfg(f))
	if !errors.Is(err, ErrNoRepositories) {
		t.Fatalf("err = %v", err)
	}
}

func TestExchangeFailureLeavesNoSecretInTheError(t *testing.T) {
	f := githubapptest.New(t)
	f.ConvertErr = true
	_, err := Create(context.Background(), cfg(f))
	if !errors.Is(err, ErrExchange) {
		t.Fatalf("err = %v", err)
	}
	noKeyIn(t, "error", err.Error())
}

func TestListingBiggerThan64KBIsRead(t *testing.T) {
	f := githubapptest.New(t)
	f.Padding = 6 << 10
	var repos []string
	for i := range 150 {
		repos = append(repos, fmt.Sprintf("octo/r%03d", i))
	}
	f.OnInstalled = installed(f, githubapptest.Install{ID: 7, Login: "octo", Repos: repos})
	res, err := Create(context.Background(), cfg(f))
	if err != nil {
		t.Fatal(err)
	}
	defer res.Zero()
	if got := len(res.Installations[0].Repos); got != 150 {
		t.Fatalf("read %d repositories", got)
	}
}

func TestInspectReportsABadRepositoryAndKeepsGoing(t *testing.T) {
	f := githubapptest.New(t)
	f.Bad["octo/broken"] = true
	f.AddInstall(githubapptest.Install{ID: 7, Login: "octo", Repos: []string{"octo/app", "octo/broken", "octo/tools"}})
	key, err := strategies.ParseGitHubAppPrivateKey([]byte(f.PEM))
	if err != nil {
		t.Fatal(err)
	}
	s := strategies.NewGitHubAppInstallationStrategy("4242", "7", key, strategies.WithGitHubAPIBase(f.URL))
	rep, err := Inspect(context.Background(), s, API{Base: f.URL})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(rep.Good, ",") != "octo/app,octo/tools" || len(rep.Bad) != 1 || rep.Bad[0].Repo != "octo/broken" {
		t.Fatalf("report = %+v", rep)
	}
	noKeyIn(t, "reason", rep.Bad[0].Reason)
	// Every token that was made was handed back.
	var made, revoked int
	for _, r := range f.Requests {
		if strings.HasSuffix(r, "/access_tokens") {
			made++
		}
		if r == "DELETE /installation/token" {
			revoked++
		}
	}
	if made != 4 || revoked != 3 {
		t.Fatalf("made %d, revoked %d", made, revoked)
	}
}

// Unit tests of the one-time page.

func testServer(t *testing.T) (*server, *int) {
	t.Helper()
	calls := new(int)
	s := &server{addr: "127.0.0.1:5555", state: "the-state", startKey: "the-key", formAction: "https://github.com/settings/apps/new?state=the-state", manifest: `{"a":"<b>"}`,
		onCode: func(context.Context, string) (string, error) {
			*calls++
			return "https://github.com/apps/x/installations/new", nil
		}}
	return s, calls
}

func visit(s *server, method, target, host string, hdr map[string]string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, target, nil)
	req.Host = host
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	w := httptest.NewRecorder()
	s.ServeHTTP(w, req)
	return w
}

func TestOnlyTheExactHostIsServed(t *testing.T) {
	s, calls := testServer(t)
	for _, host := range []string{"localhost:5555", "evil.example:5555", "127.0.0.1:5556", "127.0.0.1", "[::1]:5555", ""} {
		if w := visit(s, "GET", "/callback?code=abc&state=the-state", host, nil); w.Code != http.StatusForbidden {
			t.Errorf("host %q got %d", host, w.Code)
		}
	}
	if *calls != 0 {
		t.Fatal("a refused visit reached the exchange")
	}
}

func TestCrossOriginPostIsRefused(t *testing.T) {
	s, calls := testServer(t)
	w := visit(s, "POST", "/callback?code=abc&state=the-state", s.addr, map[string]string{"Origin": "https://evil.example"})
	if w.Code != http.StatusForbidden {
		t.Fatalf("got %d", w.Code)
	}
	if w := visit(s, "POST", "/callback?code=abc&state=the-state", s.addr, nil); w.Code != http.StatusMethodNotAllowed {
		t.Fatalf("plain post got %d", w.Code)
	}
	if *calls != 0 {
		t.Fatal("a post reached the exchange")
	}
}

func TestStateIsOneUseAndMustMatch(t *testing.T) {
	s, calls := testServer(t)
	for _, q := range []string{"", "?code=abc", "?code=abc&state=", "?code=abc&state=the-stat", "?code=abc&state=the-statee", "?state=the-state", "?code=a%2Fb&state=the-state", "?code=" + strings.Repeat("a", 200) + "&state=the-state"} {
		if w := visit(s, "GET", "/callback"+q, s.addr, nil); w.Code < 400 {
			t.Errorf("%q got %d", q, w.Code)
		}
	}
	if *calls != 0 {
		t.Fatal("a bad visit reached the exchange")
	}
	if w := visit(s, "GET", "/callback?code=abc&state=the-state", s.addr, nil); w.Code != http.StatusFound {
		t.Fatalf("right state got %d", w.Code)
	}
	if w := visit(s, "GET", "/callback?code=abc&state=the-state", s.addr, nil); w.Code != http.StatusForbidden {
		t.Fatalf("replay got %d", w.Code)
	}
	if *calls != 1 {
		t.Fatalf("exchange ran %d times", *calls)
	}
}

func TestStartPageNeedsItsKeyAndMayLoadTwice(t *testing.T) {
	s, _ := testServer(t)
	if w := visit(s, "GET", "/start", s.addr, nil); w.Code != http.StatusForbidden {
		t.Fatalf("no key got %d", w.Code)
	}
	if w := visit(s, "GET", "/start?k=nope", s.addr, nil); w.Code != http.StatusForbidden {
		t.Fatalf("wrong key got %d", w.Code)
	}
	w := visit(s, "GET", "/start?k=the-key", s.addr, nil)
	body, _ := io.ReadAll(w.Body)
	if w.Code != 200 || !strings.Contains(string(body), "&lt;b&gt;") || strings.Contains(string(body), "<b>") {
		t.Fatalf("page = %d %s", w.Code, body)
	}
	if csp := w.Header().Get("Content-Security-Policy"); !strings.Contains(csp, "form-action https://github.com") || !strings.Contains(csp, "default-src 'none'") {
		t.Fatalf("csp = %q", csp)
	}
	if w.Header().Get("Referrer-Policy") != "no-referrer" || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatal("headers")
	}
	again := visit(s, "GET", "/start?k=the-key", s.addr, nil)
	if again.Code != 200 || again.Header().Get("Content-Security-Policy") != w.Header().Get("Content-Security-Policy") {
		t.Fatalf("second visit got %d", again.Code)
	}
}

func TestListensOnLoopbackOnly(t *testing.T) {
	f := githubapptest.New(t)
	f.NoCallback = true
	var seen string
	cfg := cfg(f)
	cfg.Open = func(u string) error { seen = u; return nil }
	cfg.Timeout = 50 * time.Millisecond
	_, _ = Create(context.Background(), cfg)
	if !strings.HasPrefix(seen, "http://127.0.0.1:") {
		t.Fatalf("start address %q", seen)
	}
}

func TestShowURLWhenTheBrowserCannotOpen(t *testing.T) {
	f := githubapptest.New(t)
	var shown string
	cfg := cfg(f)
	cfg.Open = func(string) error { return errors.New("no browser") }
	cfg.ShowURL = func(u string) { shown = u }
	cfg.Timeout = 50 * time.Millisecond
	_, _ = Create(context.Background(), cfg)
	if !strings.HasPrefix(shown, "http://127.0.0.1:") {
		t.Fatalf("shown %q", shown)
	}
}

func TestSecretTextRejectsOtherEscapes(t *testing.T) {
	var s secretText
	if err := s.UnmarshalJSON([]byte("\"a\\u0041\"")); err == nil {
		t.Fatal("accepted")
	}
	if err := s.UnmarshalJSON([]byte(`"-----BEGIN-----\nx\n"`)); err != nil || string(s) != "-----BEGIN-----\nx\n" {
		t.Fatalf("%q %v", s, err)
	}
}

func repoNames(owner string, n int) []string {
	var out []string
	for i := range n {
		out = append(out, fmt.Sprintf("%s/r%03d", owner, i))
	}
	return out
}

func requireAppError(t *testing.T, err error, want error) *AppError {
	t.Helper()
	ae, ok := errors.AsType[*AppError](err)
	if !ok || !errors.Is(err, want) {
		t.Fatalf("err = %v, want an AppError of %v", err, want)
	}
	if ae.Slug != githubapptest.Slug || !strings.HasSuffix(ae.SettingsURL, "/settings/apps/"+githubapptest.Slug) {
		t.Fatalf("app error = %+v", ae)
	}
	noKeyIn(t, "error", err.Error(), ae.SettingsURL)
	return ae
}

func TestConvertedAppMustMatchTheManifest(t *testing.T) {
	cases := map[string]func(*githubapptest.Fake){
		"extra permission": func(f *githubapptest.Fake) {
			f.ConvertPerms = map[string]string{"contents": "write", "pull_requests": "write", "metadata": "read", "administration": "write"}
		},
		"wider permission": func(f *githubapptest.Fake) {
			f.ConvertPerms = map[string]string{"contents": "write", "pull_requests": "write", "metadata": "write"}
		},
		"missing permission": func(f *githubapptest.Fake) {
			f.ConvertPerms = map[string]string{"contents": "write", "metadata": "read"}
		},
		"event subscription": func(f *githubapptest.Fake) { f.ConvertEvents = []string{"push"} },
	}
	for name, mod := range cases {
		t.Run(name, func(t *testing.T) {
			f := githubapptest.New(t)
			mod(f)
			f.OnInstalled = installed(f, githubapptest.Install{ID: 7, Login: "octo", Repos: []string{"octo/app"}})
			_, err := Create(context.Background(), cfg(f))
			requireAppError(t, err, ErrAppMismatch)
			for _, r := range f.Requests {
				if strings.Contains(r, "/app/installations") {
					t.Fatalf("went on after the mismatch: %v", f.Requests)
				}
			}
		})
	}
}

func TestOwnerMustBeTheChosenOrganization(t *testing.T) {
	f := githubapptest.New(t)
	f.OwnerLogin = "someone-else"
	f.OnInstalled = installed(f, githubapptest.Install{ID: 7, Login: "acme", Repos: []string{"acme/api"}})
	c := cfg(f)
	c.Org = "acme"
	_, err := Create(context.Background(), c)
	requireAppError(t, err, ErrAppMismatch)
}

func TestOrganizationOwnedAppReportsItsOwnerAndSettingsPage(t *testing.T) {
	f := githubapptest.New(t)
	f.OwnerLogin, f.OwnerType = "Acme", "Organization"
	f.OnInstalled = installed(f, githubapptest.Install{ID: 7, Login: "acme", Repos: []string{"acme/api"}})
	c := cfg(f)
	c.Org = "acme"
	res, err := Create(context.Background(), c)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Zero()
	if res.Owner != "Acme" || res.OwnerType != "Organization" || res.Name != "Keylatch fake" || res.Permissions["contents"] != "write" {
		t.Fatalf("result = %+v", res)
	}
	if res.SettingsURL != f.URL+"/organizations/Acme/settings/apps/"+githubapptest.Slug {
		t.Fatalf("settings = %s", res.SettingsURL)
	}
}

func TestLaterFailuresSayWhereTheAppIs(t *testing.T) {
	f := githubapptest.New(t)
	c := cfg(f)
	c.Timeout = 300 * time.Millisecond
	_, err := Create(context.Background(), c)
	requireAppError(t, err, ErrNotInstalled)

	f = githubapptest.New(t)
	f.OnInstalled = installed(f, githubapptest.Install{ID: 7, Login: "octo"})
	_, err = Create(context.Background(), cfg(f))
	requireAppError(t, err, ErrNoRepositories)
}

func TestClosedTabDoesNotCancelTheExchange(t *testing.T) {
	f := githubapptest.New(t)
	f.DelayConvert = 300 * time.Millisecond
	f.BrowserTimeout = 50 * time.Millisecond
	f.OnInstalled = installed(f, githubapptest.Install{ID: 7, Login: "octo", Repos: []string{"octo/app"}})
	res, err := Create(context.Background(), cfg(f))
	if err != nil {
		t.Fatal(err)
	}
	res.Zero()
}

func TestAllInstallationsAreRead(t *testing.T) {
	f := githubapptest.New(t)
	for i := range 230 {
		f.AddInstall(githubapptest.Install{ID: int64(1000 + i), Login: fmt.Sprintf("org%d", i)})
	}
	key, err := strategies.ParseGitHubAppPrivateKey([]byte(f.PEM))
	if err != nil {
		t.Fatal(err)
	}
	s := strategies.NewGitHubAppInstallationStrategy("4242", "0", key, strategies.WithGitHubAPIBase(f.URL))
	got, err := API{Base: f.URL}.installations(context.Background(), s)
	if err != nil || len(got) != 230 {
		t.Fatalf("read %d installations: %v", len(got), err)
	}
}

func TestInspectTriesOnlyTheFirstHundred(t *testing.T) {
	f := githubapptest.New(t)
	f.AddInstall(githubapptest.Install{ID: 7, Login: "octo", Repos: repoNames("octo", 130)})
	key, _ := strategies.ParseGitHubAppPrivateKey([]byte(f.PEM))
	s := strategies.NewGitHubAppInstallationStrategy("4242", "7", key, strategies.WithGitHubAPIBase(f.URL))
	rep, err := Inspect(context.Background(), s, API{Base: f.URL})
	if err != nil || len(rep.Good) != MaxInspected || rep.Untested != 30 {
		t.Fatalf("good %d, untested %d, err %v", len(rep.Good), rep.Untested, err)
	}
}

func TestServerLimitsConnections(t *testing.T) {
	f := githubapptest.New(t)
	f.NoCallback = true
	addr := make(chan string, 1)
	c := cfg(f)
	c.Timeout = 3 * time.Second
	c.Open = func(u string) error {
		p, _ := url.Parse(u)
		addr <- p.Host
		return nil
	}
	go func() { _, _ = Create(context.Background(), c) }()
	host := <-addr
	var held []net.Conn
	for range maxConns {
		conn, err := net.Dial("tcp", host)
		if err != nil {
			t.Fatal(err)
		}
		held = append(held, conn)
	}
	// The ninth connection is not served while the eight are open.
	extra := &http.Client{Timeout: 300 * time.Millisecond, Transport: &http.Transport{DisableKeepAlives: true}}
	req, _ := http.NewRequest(http.MethodGet, "http://"+host+"/nothing", nil)
	if resp, err := extra.Do(req); err == nil {
		resp.Body.Close()
		t.Fatal("a ninth connection was served")
	}
	held[0].Close()
	time.Sleep(50 * time.Millisecond)
	resp, err := extra.Do(req)
	if err != nil {
		t.Fatalf("not served after one closed: %v", err)
	}
	resp.Body.Close()
	for _, c := range held[1:] {
		c.Close()
	}
}

func TestOddOwnerOrNameIsRefused(t *testing.T) {
	for name, mod := range map[string]func(*githubapptest.Fake){
		"owner with spaces": func(f *githubapptest.Fake) { f.OwnerLogin = "evil owner" },
		"owner too long":    func(f *githubapptest.Fake) { f.OwnerLogin = strings.Repeat("a", 80) },
		"name with escape":  func(f *githubapptest.Fake) { f.ConvertName = "Keylatch \x1b[2J" },
		"name too long":     func(f *githubapptest.Fake) { f.ConvertName = strings.Repeat("n", 101) },
	} {
		t.Run(name, func(t *testing.T) {
			f := githubapptest.New(t)
			mod(f)
			_, err := Create(context.Background(), cfg(f))
			requireAppError(t, err, ErrAppMismatch)
		})
	}
}

func TestResultCarriesTheNameAskedFor(t *testing.T) {
	f := githubapptest.New(t)
	f.OnInstalled = installed(f, githubapptest.Install{ID: 7, Login: "octo", Repos: []string{"octo/app"}})
	res, err := Create(context.Background(), cfg(f))
	if err != nil {
		t.Fatal(err)
	}
	defer res.Zero()
	if !strings.HasPrefix(res.AskedName, "Keylatch ") || res.AskedName == res.Name {
		t.Fatalf("asked %q, got %q", res.AskedName, res.Name)
	}
}

func TestAddressIsShownAgainWhenNothingComesBack(t *testing.T) {
	f := githubapptest.New(t)
	f.NoCallback = true
	var mu sync.Mutex
	var shown []string
	c := cfg(f)
	c.Timeout = 400 * time.Millisecond
	c.HintAfter = 100 * time.Millisecond
	c.ShowURL = func(u string) { mu.Lock(); shown = append(shown, u); mu.Unlock() }
	_, _ = Create(context.Background(), c)
	mu.Lock()
	defer mu.Unlock()
	if len(shown) != 1 || !strings.HasPrefix(shown[0], "http://127.0.0.1:") {
		t.Fatalf("shown %v", shown)
	}
}

func TestAddressIsNotShownAgainOnceGitHubAnswered(t *testing.T) {
	f := githubapptest.New(t)
	f.OnInstalled = func() {
		time.Sleep(300 * time.Millisecond)
		f.AddInstall(githubapptest.Install{ID: 7, Login: "octo", Repos: []string{"octo/app"}})
	}
	var mu sync.Mutex
	shown := 0
	c := cfg(f)
	c.HintAfter = 150 * time.Millisecond
	c.ShowURL = func(string) { mu.Lock(); shown++; mu.Unlock() }
	res, err := Create(context.Background(), c)
	if err != nil {
		t.Fatal(err)
	}
	res.Zero()
	mu.Lock()
	defer mu.Unlock()
	if shown != 0 {
		t.Fatalf("shown %d times after GitHub answered", shown)
	}
}
