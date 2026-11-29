package backend

import (
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// ErrInsecureEndpoint marks a backend endpoint that would send a credential
// over plain HTTP to a host other than this machine.
var ErrInsecureEndpoint = errors.New("backend endpoint must use https")

// MaxResponseBytes caps how much of one HTTP response a networked backend
// reads. A secret store answer is a few KiB; anything near this is refused
// rather than buffered.
const MaxResponseBytes = 4 << 20

// CheckEndpoint validates a backend endpoint URL. It must be absolute, carry
// no user info, and use https unless its host is a loopback address or
// "localhost" (a local dev server or emulator). The returned error names the
// endpoint without any query string.
func CheckEndpoint(raw string) error {
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("invalid endpoint: %w", err)
	}
	shown := (&url.URL{Scheme: u.Scheme, Host: u.Host, Path: u.Path}).String()
	if u.Host == "" || (u.Scheme != "https" && u.Scheme != "http") {
		return fmt.Errorf("invalid endpoint %q: want an absolute http(s) URL", shown)
	}
	if u.User != nil {
		return fmt.Errorf("invalid endpoint %q: credentials in the URL are refused", shown)
	}
	if u.Scheme == "http" && !IsLoopbackHost(u.Hostname()) {
		return fmt.Errorf("%w: %q (plain http is accepted only for a loopback host)", ErrInsecureEndpoint, shown)
	}
	return nil
}

// NewHTTPClient returns a client for a networked backend: it never follows a
// redirect, so a bearer token is never re-sent to another URL.
func NewHTTPClient(timeout time.Duration) *http.Client {
	return &http.Client{
		Timeout:       timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

// IsLoopbackHost reports whether host is "localhost" or a loopback IP.
func IsLoopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// ReadLimited reads r up to MaxResponseBytes and refuses a longer body.
func ReadLimited(r io.Reader) ([]byte, error) {
	b, err := io.ReadAll(io.LimitReader(r, MaxResponseBytes+1))
	if err != nil {
		return nil, err
	}
	if len(b) > MaxResponseBytes {
		return nil, fmt.Errorf("response larger than %d bytes refused", MaxResponseBytes)
	}
	return b, nil
}
