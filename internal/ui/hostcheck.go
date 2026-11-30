package ui

import (
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
)

// hostGuard refuses requests whose Host header is not an address this server
// is listening on, and writes whose Origin is not one of those addresses.
//
// A DNS-rebinding page reaches the server with its own name in Host and
// Origin; the browser, not the attacker, picks the destination IP. Matching
// the Host against the listen address closes that route for every path,
// including the ones that need no session.
//
// The desktop app loads http://127.0.0.1:<port> in its webview, so its pages
// send that same address as Origin. Its native client sends no Origin at all.
// Both pass.
type hostGuard struct {
	port  int          // configured port; 0 means the port is chosen at listen time
	bound atomic.Int32 // actual port once listening
	hosts map[string]bool
	anyIP bool // wildcard bind: any IP literal is a valid way to reach the server
}

// IsLoopbackBind reports whether addr (host:port or bare host) is loopback.
func IsLoopbackBind(addr string) bool { return isLoopbackBind(addr) }

func newHostGuard(bind string) *hostGuard {
	host, portStr, err := net.SplitHostPort(bind)
	if err != nil {
		host, portStr = strings.Trim(bind, "[]"), ""
	}
	port, _ := strconv.Atoi(portStr)
	g := &hostGuard{port: port, hosts: map[string]bool{
		"localhost": true, "127.0.0.1": true, "::1": true,
	}}
	host = normalizeHost(host)
	if ip := net.ParseIP(host); ip != nil && ip.IsUnspecified() {
		g.anyIP = true
	} else if host != "" {
		g.hosts[host] = true
	}
	return g
}

func (g *hostGuard) setBoundPort(p int) { g.bound.Store(int32(p)) } //nolint:gosec // port range

func normalizeHost(h string) string {
	return strings.TrimSuffix(strings.ToLower(strings.Trim(h, "[]")), ".")
}

// allowed reports whether hostport names this server.
func (g *hostGuard) allowed(hostport string) bool {
	host, portStr, err := net.SplitHostPort(hostport)
	if err != nil {
		// No port: only valid when the server is on the scheme's default port.
		host, portStr = hostport, ""
	}
	host = normalizeHost(host)
	if host == "" {
		return false
	}
	want := g.port
	if want == 0 {
		want = int(g.bound.Load())
	}
	if want != 0 {
		got, err := strconv.Atoi(portStr)
		if portStr == "" || err != nil || got != want {
			return false
		}
	}
	if g.hosts[host] {
		return true
	}
	return g.anyIP && net.ParseIP(host) != nil
}

func (g *hostGuard) middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !g.allowed(r.Host) {
			http.Error(w, "misdirected request", http.StatusMisdirectedRequest)
			return
		}
		switch r.Method {
		case http.MethodGet, http.MethodHead, http.MethodOptions:
		default:
			if origin := r.Header.Get("Origin"); origin != "" && !g.originAllowed(origin) {
				http.Error(w, "forbidden: cross-origin request", http.StatusForbidden)
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

func (g *hostGuard) originAllowed(origin string) bool {
	u, err := url.Parse(origin)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return false
	}
	return g.allowed(u.Host)
}
