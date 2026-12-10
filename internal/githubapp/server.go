package githubapp

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"fmt"
	"html"
	"net/http"
	"net/url"
	"regexp"
	"sync"
)

var codeRE = regexp.MustCompile(`^[A-Za-z0-9_-]{1,128}$`)

// server is the one-time page on the loopback address. It serves the page that
// sends the manifest to GitHub once and takes GitHub's answer once.
type server struct {
	addr       string
	state      string
	startKey   string
	formAction string
	manifest   string
	// onCode turns the code GitHub sent into the address the browser goes to
	// next. It runs at most once.
	onCode func(ctx context.Context, code string) (string, error)

	mu           sync.Mutex
	nonce        string
	callbackUsed bool
}

func randomToken() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

func (s *server) startURL() string {
	return "http://" + s.addr + "/start?k=" + url.QueryEscape(s.startKey)
}

func (s *server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h := w.Header()
	h.Set("Cache-Control", "no-store")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Content-Type", "text/html; charset=utf-8")

	// Only a request for exactly this address: a page on another name that
	// resolves here (DNS rebinding) is refused.
	if r.Host != s.addr {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		// The only visits are GET: the browser follows a link. A post from
		// another page is refused; GitHub's redirect arrives as a GET and
		// carries an Origin of its own choosing, so GET is not judged by it.
		if o := r.Header.Get("Origin"); o != "" && o != "http://"+s.addr {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	switch r.URL.Path {
	case "/start":
		s.start(w, r)
	case "/callback":
		s.callback(w, r)
	default:
		http.NotFound(w, r)
	}
}

func (s *server) start(w http.ResponseWriter, r *http.Request) {
	if subtle.ConstantTimeCompare([]byte(r.URL.Query().Get("k")), []byte(s.startKey)) != 1 {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	// The page may load more than once (a browser can reload it or open it
	// twice); it only carries the manifest and state, and needs the key. The
	// callback is the single-use part.
	s.mu.Lock()
	if s.nonce == "" {
		n, err := randomToken()
		if err != nil {
			s.mu.Unlock()
			http.Error(w, "error", http.StatusInternalServerError)
			return
		}
		s.nonce = n
	}
	nonce := s.nonce
	s.mu.Unlock()
	origin := ""
	if u, err := url.Parse(s.formAction); err == nil {
		origin = u.Scheme + "://" + u.Host
	}
	w.Header().Set("Content-Security-Policy", "default-src 'none'; script-src 'nonce-"+nonce+"'; form-action "+origin+"; base-uri 'none'; frame-ancestors 'none'")
	fmt.Fprintf(w, `<!doctype html><html><head><meta charset="utf-8"><title>Keylatch</title></head><body>`+
		`<form method="post" action="%s"><input type="hidden" name="manifest" value="%s">`+
		`<p>Sending you to GitHub.</p><noscript><button type="submit">Continue to GitHub</button></noscript></form>`+
		`<script nonce="%s">document.forms[0].submit()</script></body></html>`,
		html.EscapeString(s.formAction), html.EscapeString(s.manifest), nonce)
}

func (s *server) callback(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	// A wrong state does not use up the right one.
	if subtle.ConstantTimeCompare([]byte(q.Get("state")), []byte(s.state)) != 1 {
		http.Error(w, "This link is not valid.", http.StatusForbidden)
		return
	}
	code := q.Get("code")
	if !codeRE.MatchString(code) {
		http.Error(w, "This link is not valid.", http.StatusBadRequest)
		return
	}
	s.mu.Lock()
	used := s.callbackUsed
	s.callbackUsed = true
	s.mu.Unlock()
	if used {
		http.Error(w, "This link was already used.", http.StatusForbidden)
		return
	}
	next, err := s.onCode(r.Context(), code)
	if err != nil {
		http.Error(w, "Keylatch could not finish. Return to the terminal.", http.StatusBadGateway)
		return
	}
	http.Redirect(w, r, next, http.StatusFound)
}
