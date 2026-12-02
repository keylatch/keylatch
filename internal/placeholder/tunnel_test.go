package placeholder

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
)

func TestMisaddressedHoldsRequestsToTheTunnelsAuthority(t *testing.T) {
	for _, tc := range []struct {
		name, requestURI, host, want string
	}{
		{"own authority with port", "/x", "api.example.com:443", ""},
		{"own authority without the default port", "/x", "api.example.com", ""},
		{"own authority, other case", "/x", "API.Example.com", ""},
		{"another host", "/x", "evil.example", reasonMisdirected},
		{"another port", "/x", "api.example.com:8443", reasonMisdirected},
		{"a user-info trick", "/x", "api.example.com@evil.example", reasonMisdirected},
		{"an unparsable host", "/x", "api.example.com:bad", reasonMisdirected},
		{"absolute form", "https://evil.example/x", "api.example.com", reasonAbsoluteForm},
		{"absolute form to the tunnel's own host", "https://api.example.com/x", "api.example.com", reasonAbsoluteForm},
	} {
		r := httptest.NewRequest(http.MethodGet, "/x", nil)
		r.RequestURI, r.Host = tc.requestURI, tc.host
		if got := Misaddressed(r, "api.example.com", "443"); got != tc.want {
			t.Errorf("%s: got %q, want %q", tc.name, got, tc.want)
		}
	}
}

func TestRefuseMisaddressedAnswersWithTheStatusItReturns(t *testing.T) {
	for reason, want := range map[string]int{reasonAbsoluteForm: http.StatusBadRequest, reasonMisdirected: http.StatusMisdirectedRequest} {
		rec := httptest.NewRecorder()
		if got := RefuseMisaddressed(rec, reason); got != want || rec.Code != want {
			t.Errorf("%s: returned %d, sent %d, want %d", reason, got, rec.Code, want)
		}
	}
}

func TestForwardHeadersKeepsOnlyWhatMayGoUpstream(t *testing.T) {
	in := http.Header{
		"Connection":          {"X-Hop, Keep-Alive"},
		"X-Hop":               {"1"},
		"Proxy-Authorization": {"Bearer t"},
		"Accept-Encoding":     {"gzip"},
		"X-Keylatch-Session":  {"s"},
		"Content-Type":        {"application/json"},
		"X-Request-Id":        {"7"},
	}
	out := ForwardHeaders(in)
	for _, gone := range []string{"Connection", "X-Hop", "Proxy-Authorization", "Accept-Encoding", "X-Keylatch-Session"} {
		if _, ok := out[gone]; ok {
			t.Errorf("%s was forwarded", gone)
		}
	}
	if out.Get("Content-Type") != "application/json" || out.Get("X-Request-Id") != "7" {
		t.Errorf("an ordinary header was dropped: %v", out)
	}
	if in.Get("X-Hop") == "" {
		t.Error("the caller's headers were modified")
	}
}

func TestRelayMasksTheSecretInHeadersAndBody(t *testing.T) {
	const secret = "ghs_SECRETtokenVALUE"
	resp := &http.Response{
		StatusCode: http.StatusFound,
		Header: http.Header{
			"Location":   {"https://elsewhere.example/?t=" + secret},
			"X-Echo":     {"Bearer " + secret},
			"Connection": {"close"},
		},
		Body: io.NopCloser(strings.NewReader("you sent " + secret + " and more")),
	}
	rec := httptest.NewRecorder()
	Relay(rec, resp, []byte(secret))
	out := rec.Result()
	defer func() { _ = out.Body.Close() }()
	body, _ := io.ReadAll(out.Body)
	all := string(body) + out.Header.Get("Location") + out.Header.Get("X-Echo")
	if strings.Contains(all, secret) {
		t.Fatalf("the secret reached the caller: %q", all)
	}
	if out.StatusCode != http.StatusFound {
		t.Errorf("status %d: a redirect must go back to the caller as it is", out.StatusCode)
	}
	if out.Header.Get("Connection") != "" {
		t.Error("a hop-by-hop header was relayed")
	}
}

func TestRelayMasksASecretSplitAcrossWrites(t *testing.T) {
	const secret = "ghs_SECRETtokenVALUE"
	pr, pw := io.Pipe()
	go func() {
		_, _ = pw.Write([]byte("a " + secret[:9]))
		_, _ = pw.Write([]byte(secret[9:] + " z"))
		_ = pw.Close()
	}()
	rec := httptest.NewRecorder()
	Relay(rec, &http.Response{StatusCode: 200, Header: http.Header{}, ContentLength: -1, Body: pr}, []byte(secret))
	if got := rec.Body.String(); strings.Contains(got, secret) || !strings.HasPrefix(got, "a ") {
		t.Fatalf("got %q", got)
	}
}

func TestRelayDropsTheDeclaredLengthWhenMaskingChangesTheBody(t *testing.T) {
	const secret = "ghs_SECRETtokenVALUE"
	body := "you sent " + secret
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", strconv.Itoa(len(body)))
		_, _ = io.WriteString(w, body)
	}))
	defer srv.Close()
	front := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		resp, err := http.Get(srv.URL)
		if err != nil {
			t.Error(err)
			return
		}
		defer func() { _ = resp.Body.Close() }()
		if resp.ContentLength != int64(len(body)) {
			t.Errorf("upstream declared %d", resp.ContentLength)
		}
		Relay(w, resp, []byte(secret))
	}))
	defer front.Close()
	resp, err := http.Get(front.URL)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	got, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("the masked body does not match a declared length: %v", err)
	}
	if strings.Contains(string(got), secret) || !strings.HasPrefix(string(got), "you sent ") {
		t.Fatalf("got %q", got)
	}
}

func TestRelayDropsHeadersTheResponseNamesInConnection(t *testing.T) {
	rec := httptest.NewRecorder()
	Relay(rec, &http.Response{StatusCode: 200, Header: http.Header{
		"Connection": {"X-Hop, close"}, "X-Hop": {"1"}, "X-Keep": {"2"},
	}, Body: io.NopCloser(strings.NewReader(""))}, []byte("secret-value"))
	if rec.Header().Get("X-Hop") != "" || rec.Header().Get("X-Keep") != "2" {
		t.Fatalf("headers: %v", rec.Header())
	}
}

func TestForwardHeadersDropsMethodOverrides(t *testing.T) {
	out := ForwardHeaders(http.Header{"X-Http-Method-Override": {"DELETE"}, "X-Http-Method": {"DELETE"}, "X-Method-Override": {"DELETE"}, "X-Ok": {"1"}})
	if len(out) != 1 || out.Get("X-Ok") != "1" {
		t.Fatalf("got %v", out)
	}
}

func TestSNIMatchesIgnoresCaseAndATrailingDot(t *testing.T) {
	for sni, want := range map[string]bool{"github.com": true, "GitHub.com": true, "github.com.": true, "api.github.com": false, "github.com.evil": false} {
		if got := sniMatches(sni, "github.com"); got != want {
			t.Errorf("%q: got %v", sni, got)
		}
	}
}
