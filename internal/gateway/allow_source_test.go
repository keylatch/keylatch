package gateway

import (
	"bytes"
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/keylatch/keylatch/internal/audit"
)

func newSourceTestServer(t *testing.T, cidrs ...string) *Server {
	t.Helper()
	prefixes, err := ParseAllowSources(cidrs)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	s, err := New(ServerOptions{
		SigningKey:     make([]byte, 32),
		ApprovalsDir:   filepath.Join(dir, "approvals"),
		TokenStorePath: filepath.Join(dir, "tokens.json"),
		Env:            func(string) string { return "" },
		AllowSources:   prefixes,
	})
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func serveFrom(s *Server, remoteAddr, path string, hdr map[string]string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1"+path, nil)
	req.RemoteAddr = remoteAddr
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	w := httptest.NewRecorder()
	s.httpSrv.Handler.ServeHTTP(w, req)
	return w
}

func TestAllowSource(t *testing.T) {
	s := newSourceTestServer(t, "192.168.122.0/24", "fd00:1::/64")
	cases := []struct {
		name    string
		remote  string
		refused bool
	}{
		{"ipv4 inside", "192.168.122.17:50000", false},
		{"ipv4 outside", "192.168.123.17:50000", true},
		{"ipv4 loopback outside", "127.0.0.1:50000", true},
		{"ipv6 inside", "[fd00:1::5]:50000", false},
		{"ipv6 outside", "[fd00:2::5]:50000", true},
		{"ipv4-mapped inside", "[::ffff:192.168.122.9]:50000", false},
		{"ipv4-mapped outside", "[::ffff:10.0.0.9]:50000", true},
		{"ipv6 zone inside", "[fd00:1::5%eth0]:50000", false},
		{"unparsable peer", "not-an-address", true},
		{"empty peer", "", true},
		{"unix socket peer", "@", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			w := serveFrom(s, tc.remote, "/health", nil)
			if tc.refused {
				if w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), "source_not_allowed") {
					t.Fatalf("got %d %s, want 403 source_not_allowed", w.Code, w.Body.String())
				}
				return
			}
			if w.Code != http.StatusOK {
				t.Fatalf("got %d, want 200", w.Code)
			}
		})
	}
}

func TestAllowSourceRefusesBeforeAuth(t *testing.T) {
	s := newSourceTestServer(t, "192.168.122.0/24")

	// No token: a permitted peer is asked to authenticate, a refused peer is not.
	if w := serveFrom(s, "192.168.122.2:1", "/api/openrouter/chat", nil); w.Code != http.StatusUnauthorized {
		t.Fatalf("inside peer without token = %d, want 401", w.Code)
	}
	w := serveFrom(s, "10.9.9.9:1", "/api/openrouter/chat", map[string]string{"Authorization": "Bearer anything"})
	if w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), "source_not_allowed") {
		t.Fatalf("outside peer = %d %s, want 403 source_not_allowed", w.Code, w.Body.String())
	}
}

func TestAllowSourceIgnoresForwardingHeaders(t *testing.T) {
	s := newSourceTestServer(t, "192.168.122.0/24")
	spoof := map[string]string{
		"X-Forwarded-For": "192.168.122.5",
		"X-Real-IP":       "192.168.122.5",
		"Forwarded":       "for=192.168.122.5",
	}
	if w := serveFrom(s, "10.9.9.9:1", "/health", spoof); w.Code != http.StatusForbidden {
		t.Fatalf("outside peer with spoofed headers = %d, want 403", w.Code)
	}
	hostile := map[string]string{"X-Forwarded-For": "10.9.9.9"}
	if w := serveFrom(s, "192.168.122.5:1", "/health", hostile); w.Code != http.StatusOK {
		t.Fatalf("inside peer with outside X-Forwarded-For = %d, want 200", w.Code)
	}
}

func TestAllowSourceEmptyListAllowsAll(t *testing.T) {
	s := newSourceTestServer(t)
	if w := serveFrom(s, "203.0.113.7:1", "/health", nil); w.Code != http.StatusOK {
		t.Fatalf("got %d, want 200", w.Code)
	}
}

func TestParseAllowSources(t *testing.T) {
	good, err := ParseAllowSources([]string{"10.0.0.7/24", " fd00::/8 ", "192.168.0.1/32"})
	if err != nil {
		t.Fatal(err)
	}
	if got := good[0].String(); got != "10.0.0.0/24" {
		t.Errorf("host bits not masked: %s", got)
	}
	for _, bad := range []string{"", "10.0.0.0", "10.0.0.0/33", "fd00::/129", "not-a-cidr", "10.0.0.0/24/8", "::ffff:10.0.0.0/104", "fe80::1%eth0/64"} {
		if _, err := ParseAllowSources([]string{bad}); err == nil {
			t.Errorf("ParseAllowSources(%q) accepted a malformed CIDR", bad)
		}
	}
}

func serveFromLocal(s *Server, remoteAddr string, local net.Addr, path string) *httptest.ResponseRecorder {
	return serveMethodFromLocal(s, http.MethodGet, remoteAddr, local, path)
}

func serveMethodFromLocal(s *Server, method, remoteAddr string, local net.Addr, path string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, "http://127.0.0.1"+path, nil)
	req.RemoteAddr = remoteAddr
	if local != nil {
		req = req.WithContext(context.WithValue(req.Context(), http.LocalAddrContextKey, local))
	}
	w := httptest.NewRecorder()
	s.httpSrv.Handler.ServeHTTP(w, req)
	return w
}

func TestAllowSourceAcceptsAHealthCheckFromItsOwnAddress(t *testing.T) {
	s := newSourceTestServer(t, "192.168.122.0/24")
	tcp := func(ip string) net.Addr { return &net.TCPAddr{IP: net.ParseIP(ip), Port: 8080} }
	cases := []struct {
		name    string
		remote  string
		local   net.Addr
		refused bool
	}{
		{"own address", "172.18.0.2:41000", tcp("172.18.0.2"), false},
		{"own ipv6 address", "[fd00:9::2]:41000", tcp("fd00:9::2"), false},
		{"own loopback", "127.0.0.1:41000", tcp("127.0.0.1"), false},
		{"mapped peer, plain local", "[::ffff:172.18.0.2]:41000", tcp("172.18.0.2"), false},
		{"plain peer, mapped local", "172.18.0.2:41000", tcp("::ffff:172.18.0.2"), false},
		{"another host", "172.18.0.9:41000", tcp("172.18.0.2"), true},
		{"another host on loopback", "127.0.0.2:41000", tcp("127.0.0.1"), true},
		{"unspecified local", "0.0.0.0:41000", tcp("0.0.0.0"), true},
		{"unspecified ipv6 local", "[::]:41000", tcp("::"), true},
		{"no local address", "172.18.0.2:41000", nil, true},
		{"local address that is no ip", "172.18.0.2:41000", &net.UnixAddr{Name: "/run/gw.sock", Net: "unix"}, true},
		{"still inside the prefixes", "192.168.122.5:41000", tcp("172.18.0.2"), false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			w := serveFromLocal(s, tc.remote, tc.local, "/health")
			if tc.refused {
				if w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), "source_not_allowed") {
					t.Fatalf("got %d %s, want 403 source_not_allowed", w.Code, w.Body.String())
				}
				return
			}
			if w.Code != http.StatusOK {
				t.Fatalf("got %d, want 200", w.Code)
			}
		})
	}
}

func TestAllowSourceSelfConnectionIsOnlyForTheHealthRoute(t *testing.T) {
	s := newSourceTestServer(t, "192.168.122.0/24")
	local := &net.TCPAddr{IP: net.ParseIP("172.18.0.2"), Port: 8080}
	for _, tc := range []struct {
		method, path string
		refused      bool
	}{
		{http.MethodGet, "/health", false},
		{http.MethodHead, "/health", false},
		{http.MethodPost, "/health", true},
		{http.MethodDelete, "/health", true},
		{http.MethodGet, "/health/", true},
		{http.MethodGet, "/health/raw", true},
		{http.MethodGet, "/healthz", true},
		{http.MethodGet, "/", true},
		{http.MethodGet, "/api/openrouter/chat", true},
		{http.MethodPost, "/api/openrouter/chat", true},
	} {
		w := serveMethodFromLocal(s, tc.method, "172.18.0.2:41000", local, tc.path)
		if tc.refused && (w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), "source_not_allowed")) {
			t.Errorf("%s %s from itself = %d %s, want 403 source_not_allowed", tc.method, tc.path, w.Code, w.Body.String())
		}
		if !tc.refused && w.Code != http.StatusOK {
			t.Errorf("%s %s from itself = %d, want 200", tc.method, tc.path, w.Code)
		}
	}
}

func TestAllowSourceDoesNotAuditASelfConnection(t *testing.T) {
	prefixes, err := ParseAllowSources([]string{"192.168.122.0/24"})
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	auditDir := filepath.Join(dir, "audit")
	if err := os.Mkdir(auditDir, 0o700); err != nil {
		t.Fatal(err)
	}
	logger, err := audit.Open(filepath.Join(auditDir, "audit.log"), bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 32))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = logger.Close() })
	s, err := New(ServerOptions{
		SigningKey:     make([]byte, 32),
		ApprovalsDir:   filepath.Join(dir, "approvals"),
		TokenStorePath: filepath.Join(dir, "tokens.json"),
		Env:            func(string) string { return "" },
		AllowSources:   prefixes,
		AuditLogger:    logger,
	})
	if err != nil {
		t.Fatal(err)
	}
	denied := func() int {
		events, err := logger.Scan(audit.SinceOpts{})
		if err != nil {
			t.Fatal(err)
		}
		n := 0
		for _, e := range events {
			if e.Action == audit.ActionGatewayCall && e.Outcome == audit.OutcomeDenied {
				n++
			}
		}
		return n
	}
	local := &net.TCPAddr{IP: net.ParseIP("172.18.0.2"), Port: 8080}
	if w := serveFromLocal(s, "172.18.0.2:41000", local, "/health"); w.Code != http.StatusOK {
		t.Fatalf("self-connection = %d, want 200", w.Code)
	}
	if n := denied(); n != 0 {
		t.Fatalf("a health check from itself was audited as a refusal (%d events)", n)
	}
	if w := serveFromLocal(s, "172.18.0.2:41000", local, "/api/openrouter/chat"); w.Code != http.StatusForbidden {
		t.Fatalf("another route from itself = %d, want 403", w.Code)
	}
	if n := denied(); n != 1 {
		t.Fatalf("refusals on record after another route from itself = %d, want 1", n)
	}
	if w := serveMethodFromLocal(s, http.MethodPost, "172.18.0.2:41000", local, "/health"); w.Code != http.StatusForbidden {
		t.Fatalf("POST /health from itself = %d, want 403", w.Code)
	}
	if n := denied(); n != 2 {
		t.Fatalf("refusals on record after POST /health from itself = %d, want 2", n)
	}
	if w := serveFromLocal(s, "172.18.0.9:41000", local, "/health"); w.Code != http.StatusForbidden {
		t.Fatalf("another host = %d, want 403", w.Code)
	}
	if n := denied(); n != 3 {
		t.Fatalf("refusals on record = %d, want 3", n)
	}
}
