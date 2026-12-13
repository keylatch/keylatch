// Package githubapptest is a fake GitHub and a fake browser for tests of the
// manifest flow.
package githubapptest

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"html"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

const (
	AppID         = 4242
	Slug          = "keylatch-fake"
	ClientSecret  = "CLIENT-SECRET-VALUE"
	WebhookSecret = "WEBHOOK-SECRET-VALUE" //nolint:gosec // G101: a marker tests look for in output, not a credential
)

type Install struct {
	ID    int64
	Login string
	Repos []string
}

// Fake answers the pages and API calls the flow makes, and plays the
// browser. It checks every App token against the App's public key.
type Fake struct {
	t   *testing.T
	srv *httptest.Server
	key *rsa.PrivateKey
	PEM string
	URL string

	mu         sync.Mutex
	Installs   []Install
	Bad        map[string]bool
	codes      map[string]bool
	PostedPath string
	Manifest   map[string]any
	Requests   []string
	Padding    int
	ConvertErr bool
	// What the conversion reports; empty means what the manifest asked for.
	ConvertPerms  map[string]string
	ConvertEvents []string
	OwnerLogin    string
	ConvertName   string
	OwnerType     string
	// DelayConvert holds the conversion reply back.
	DelayConvert time.Duration
	// BrowserTimeout makes the browser give up on the callback page after this
	// long, as a closed tab does.
	BrowserTimeout time.Duration

	// what the browser does
	WrongStateFirst bool
	Replay          bool
	NoCallback      bool
	OnInstalled     func()
	CallbackStatus  []int
	StartStatus     []int
	Done            chan struct{}
}

func New(t *testing.T) *Fake {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	f := &Fake{t: t, key: key, Bad: map[string]bool{}, codes: map[string]bool{}, Done: make(chan struct{})}
	f.PEM = string(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)}))
	f.srv = httptest.NewServer(http.HandlerFunc(f.serve))
	f.URL = f.srv.URL
	t.Cleanup(f.srv.Close)
	return f
}

// AddInstall records that the person installed the App on an account.
func (f *Fake) AddInstall(in Install) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.Installs = append(f.Installs, in)
}

func (f *Fake) record(r *http.Request) {
	f.mu.Lock()
	f.Requests = append(f.Requests, r.Method+" "+r.URL.Path)
	f.mu.Unlock()
}

func (f *Fake) appJWT(r *http.Request) bool {
	parts := strings.Split(strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "), ".")
	if len(parts) != 3 {
		return false
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return false
	}
	sum := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if rsa.VerifyPKCS1v15(&f.key.PublicKey, crypto.SHA256, sum[:], sig) != nil {
		return false
	}
	claims, _ := base64.RawURLEncoding.DecodeString(parts[1])
	var c struct{ Iss string }
	_ = json.Unmarshal(claims, &c)
	return c.Iss == strconv.Itoa(AppID)
}

func (f *Fake) installByID(id string) *Install {
	f.mu.Lock()
	defer f.mu.Unlock()
	for i := range f.Installs {
		if strconv.FormatInt(f.Installs[i].ID, 10) == id {
			return &f.Installs[i]
		}
	}
	return nil
}

func (f *Fake) serve(w http.ResponseWriter, r *http.Request) {
	f.record(r)
	p := r.URL.Path
	switch {
	case r.Method == http.MethodPost && (p == "/settings/apps/new" || (strings.HasPrefix(p, "/organizations/") && strings.HasSuffix(p, "/settings/apps/new"))):
		_ = r.ParseForm()
		var m map[string]any
		if json.Unmarshal([]byte(r.PostForm.Get("manifest")), &m) != nil {
			http.Error(w, "bad manifest", http.StatusUnprocessableEntity)
			return
		}
		code := fmt.Sprintf("code-%d", len(f.codes)+1)
		f.mu.Lock()
		f.Manifest, f.PostedPath, f.codes[code] = m, p, true
		f.mu.Unlock()
		redirect, _ := m["redirect_url"].(string)
		http.Redirect(w, r, redirect+"?code="+code+"&state="+url.QueryEscape(r.URL.Query().Get("state")), http.StatusFound)
	case r.Method == http.MethodPost && strings.HasPrefix(p, "/app-manifests/"):
		code := strings.TrimSuffix(strings.TrimPrefix(p, "/app-manifests/"), "/conversions")
		f.mu.Lock()
		ok := f.codes[code] && !f.ConvertErr
		delete(f.codes, code)
		perms := f.ConvertPerms
		if perms == nil {
			perms = map[string]string{}
			asked, _ := f.Manifest["default_permissions"].(map[string]any)
			for k, v := range asked {
				perms[k], _ = v.(string)
			}
		}
		events, login, typ, delay := f.ConvertEvents, f.OwnerLogin, f.OwnerType, f.DelayConvert
		f.mu.Unlock()
		name := f.ConvertName
		if name == "" {
			name = "Keylatch fake"
		}
		if login == "" {
			login = "octo"
		}
		if typ == "" {
			typ = "User"
		}
		time.Sleep(delay)
		if !ok {
			http.Error(w, `{"message":"Not Found"}`, 404)
			return
		}
		w.WriteHeader(201)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"id": AppID, "slug": Slug, "name": name, "permissions": perms, "events": events,
			"owner": map[string]any{"login": login, "type": typ},
			"pem":   f.PEM, "client_secret": ClientSecret, "webhook_secret": WebhookSecret,
		})
	case r.Method == http.MethodGet && p == "/app":
		if !f.appJWT(r) {
			http.Error(w, "bad jwt", http.StatusUnauthorized)
			return
		}
		f.mu.Lock()
		login, typ := f.OwnerLogin, f.OwnerType
		f.mu.Unlock()
		if login == "" {
			login = "octo"
		}
		if typ == "" {
			typ = "User"
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"owner": map[string]any{"login": login, "type": typ}})
	case r.Method == http.MethodGet && p == "/app/installations":
		if !f.appJWT(r) {
			http.Error(w, "bad jwt", http.StatusUnauthorized)
			return
		}
		f.mu.Lock()
		out := []map[string]any{}
		for _, in := range f.Installs {
			out = append(out, map[string]any{"id": in.ID, "account": map[string]any{"login": in.Login}})
		}
		f.mu.Unlock()
		page, _ := strconv.Atoi(r.URL.Query().Get("page"))
		per, _ := strconv.Atoi(r.URL.Query().Get("per_page"))
		lo, hi := min((page-1)*per, len(out)), min(page*per, len(out))
		_ = json.NewEncoder(w).Encode(out[lo:hi])
	case r.Method == http.MethodPost && strings.HasSuffix(p, "/access_tokens"):
		if !f.appJWT(r) {
			http.Error(w, "bad jwt", http.StatusUnauthorized)
			return
		}
		in := f.installByID(strings.Split(p, "/")[3])
		if in == nil {
			http.Error(w, "not found", 404)
			return
		}
		var req struct {
			Repositories []string          `json:"repositories"`
			Permissions  map[string]string `json:"permissions"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		repos := []map[string]any{}
		if len(req.Repositories) == 0 {
			for _, name := range in.Repos {
				repos = append(repos, map[string]any{"full_name": name})
			}
		}
		for _, name := range req.Repositories {
			full := in.Login + "/" + name
			if f.Bad[full] {
				http.Error(w, `{"message":"Unprocessable"}`, http.StatusUnprocessableEntity)
				return
			}
			repos = append(repos, map[string]any{"full_name": full})
		}
		w.WriteHeader(201)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"token": fmt.Sprintf("ghs_%d_", in.ID) + strings.Repeat("a", 36), "expires_at": nowPlus(),
			"permissions": req.Permissions, "repositories": repos,
		})
	case r.Method == http.MethodGet && p == "/installation/repositories":
		// The token names its installation.
		id := strings.Split(strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ghs_"), "_")[0]
		var in Install
		if found := f.installByID(id); found != nil {
			in = *found
		}
		f.mu.Lock()
		pad := f.Padding
		f.mu.Unlock()
		page, _ := strconv.Atoi(r.URL.Query().Get("page"))
		per, _ := strconv.Atoi(r.URL.Query().Get("per_page"))
		lo, hi := (page-1)*per, page*per
		if lo > len(in.Repos) {
			lo = len(in.Repos)
		}
		if hi > len(in.Repos) {
			hi = len(in.Repos)
		}
		repos := []map[string]any{}
		for _, name := range in.Repos[lo:hi] {
			repos = append(repos, map[string]any{"full_name": name, "description": strings.Repeat("x", pad)})
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"total_count": len(in.Repos), "repositories": repos})
	case r.Method == http.MethodDelete && p == "/installation/token":
		w.WriteHeader(204)
	default:
		http.NotFound(w, r)
	}
}

func nowPlus() string {
	return time.Now().Add(55 * time.Minute).UTC().Format(time.RFC3339)
}

var formRE = regexp.MustCompile(`action="([^"]*)"><input type="hidden" name="manifest" value="([^"]*)"`)

// Open plays the person: it follows the start page to GitHub, presses create
// and then lets GitHub's redirect reach the loopback address.
func (f *Fake) Open(startURL string) error {
	go f.browse(startURL)
	return nil
}

func (f *Fake) browse(startURL string) {
	defer func() {
		select {
		case <-f.Done:
		default:
			close(f.Done)
		}
	}()
	noFollow := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := noFollow.Get(startURL)
	if err != nil {
		return
	}
	page, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	f.mu.Lock()
	f.StartStatus = append(f.StartStatus, resp.StatusCode)
	f.mu.Unlock()
	m := formRE.FindSubmatch(page)
	if m == nil {
		return
	}
	action, manifest := html.UnescapeString(string(m[1])), html.UnescapeString(string(m[2]))
	post, err := noFollow.PostForm(action, url.Values{"manifest": {manifest}})
	if err != nil {
		return
	}
	post.Body.Close()
	loc := post.Header.Get("Location")
	if f.NoCallback || loc == "" {
		return
	}
	hitter := &http.Client{Timeout: f.BrowserTimeout, CheckRedirect: noFollow.CheckRedirect}
	hit := func(target string) {
		resp, err := hitter.Get(target)
		if err != nil {
			return
		}
		resp.Body.Close()
		f.mu.Lock()
		f.CallbackStatus = append(f.CallbackStatus, resp.StatusCode)
		f.mu.Unlock()
	}
	if f.WrongStateFirst {
		u, _ := url.Parse(loc)
		q := u.Query()
		q.Set("state", "not-the-state")
		u.RawQuery = q.Encode()
		hit(u.String())
	}
	hit(loc)
	if f.OnInstalled != nil {
		f.OnInstalled()
	}
	if f.Replay {
		hit(loc)
	}
}
