//go:build !windows

package session

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keylatch/keylatch/internal/audit"
)

type nopAudit struct{}

func (nopAudit) Emit(context.Context, audit.Event) error { return nil }

type brokenAudit struct{}

func (brokenAudit) Emit(context.Context, audit.Event) error { return audit.ErrUnavailable }
func (brokenAudit) Ready() error                            { return audit.ErrUnavailable }

func privateDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "kl")
	require.NoError(t, err)
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return dir
}

func TestListenUnixModeStaleAndRefusals(t *testing.T) {
	dir := privateDir(t)
	path := filepath.Join(dir, "a.sock")

	ln, err := listenUnix(path)
	require.NoError(t, err)
	fi, err := os.Stat(path)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o600), fi.Mode().Perm())
	entries, _ := os.ReadDir(dir)
	assert.Len(t, entries, 1, "the staging directory is gone")

	_, err = listenUnix(path)
	assert.ErrorContains(t, err, "another process is listening")

	require.NoError(t, ln.Close())
	ln2, err := listenUnix(path)
	require.NoError(t, err, "a socket nobody answers on is replaced")
	require.NoError(t, ln2.Close())

	regular := filepath.Join(dir, "file")
	require.NoError(t, os.WriteFile(regular, nil, 0o600))
	_, err = listenUnix(regular)
	assert.ErrorContains(t, err, "not a socket")

	long := filepath.Join(dir, strings.Repeat("x", 100))
	require.NoError(t, os.Mkdir(long, 0o700))
	_, err = listenUnix(filepath.Join(long, "a.sock"))
	assert.ErrorContains(t, err, "too long")
	_, err = listenUnix(filepath.Join(dir, "missing", "a.sock"))
	assert.Error(t, err)
	_, err = listenUnix(regular + "/a.sock")
	assert.Error(t, err)

	open := filepath.Join(dir, "open")
	require.NoError(t, os.Mkdir(open, 0o700))
	require.NoError(t, os.Chmod(open, 0o770))
	_, err = listenUnix(filepath.Join(open, "a.sock"))
	assert.ErrorContains(t, err, "writable by group or others")
}

func TestNewRefusesUnsafeOptions(t *testing.T) {
	dir := privateDir(t)
	tok := filepath.Join(dir, "tok")
	require.NoError(t, os.WriteFile(tok, []byte("x"), 0o600))
	base := Options{
		Policy: Policy{Version: 1, Allow: []string{"a.example.com"}},
		Listen: filepath.Join(dir, "l.sock"), Control: filepath.Join(dir, "c.sock"), Audit: nopAudit{}, Lookup: testLookup,
	}
	mut := func(f func(*Options)) Options { o := base; f(&o); return o }

	for name, o := range map[string]Options{
		"no audit":        mut(func(o *Options) { o.Audit = nil }),
		"audit not ready": mut(func(o *Options) { o.Audit = brokenAudit{} }),
		"no sockets":      mut(func(o *Options) { o.Listen = "" }),
		"same socket":     mut(func(o *Options) { o.Control = o.Listen }),
		"bad policy":      mut(func(o *Options) { o.Policy.Version = 3 }),
		"ttl above max":   mut(func(o *Options) { o.TTL = 9 * time.Hour }),
		"missing file": mut(func(o *Options) {
			o.Policy.Credentials = []Credential{{Provider: "alpha", Fields: map[string]string{"token": filepath.Join(dir, "none")}}}
		}),
		"unknown provider": mut(func(o *Options) {
			o.Policy.Credentials = []Credential{{Provider: "nope", Fields: map[string]string{"token": tok}}}
		}),
		"control path unusable": mut(func(o *Options) { o.Control = filepath.Join(dir, "missing", "c.sock") }),
	} {
		s, err := New(o)
		assert.Error(t, err, name)
		assert.Nil(t, s, name)
	}
	_, err := os.Stat(base.Listen)
	assert.True(t, os.IsNotExist(err), "a failed start leaves no socket behind")
}

func TestServeStopsWhenContextIsCancelled(t *testing.T) {
	dir := privateDir(t)
	s, err := New(Options{
		Policy: Policy{Version: 1, Allow: []string{"a.example.com"}},
		Listen: filepath.Join(dir, "l.sock"), Control: filepath.Join(dir, "c.sock"), Audit: nopAudit{},
	})
	require.NoError(t, err)
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan Stats, 1)
	go func() { done <- s.Serve(ctx) }()
	c, err := net.Dial("unix", filepath.Join(dir, "c.sock"))
	require.NoError(t, err)
	defer func() { _ = c.Close() }()
	cancel()
	select {
	case st := <-done:
		assert.Equal(t, StateClosed, st.State)
		assert.Equal(t, "signal", st.CloseReason)
	case <-time.After(5 * time.Second):
		t.Fatal("Serve did not stop")
	}
	assert.Equal(t, Info{}.CAPEM, s.Info().CAPEM, "no credentials, no CA")
	assert.Empty(t, s.Info().Env)
	assert.NotEmpty(t, s.ID())
	assert.False(t, s.ExpiresAt().IsZero())
	_, err = s.SetPolicy([]string{"b.example.com"})
	assert.Error(t, err, "a closed session takes no policy")
}

func TestScrubKeepsGuestStringsHarmless(t *testing.T) {
	s := &Server{}
	assert.Equal(t, "a?b", s.scrub("a\x00b"))
	assert.Equal(t, "?", s.scrub("\xff"))
	assert.Len(t, s.scrub(strings.Repeat("a", 400)), 253)
}

func TestParseRequestLine(t *testing.T) {
	m, target, ok := parseRequestLine([]byte("CONNECT a.test:443 HTTP/1.1\r\n"))
	assert.True(t, ok)
	assert.Equal(t, "CONNECT", m)
	assert.Equal(t, "a.test:443", target)
	for _, bad := range []string{"", "CONNECT a.test:443\r\n", "CONNECT a b HTTP/1.1\r\n", "CONNECT a HTTP/2\r\n"} {
		_, _, ok = parseRequestLine([]byte(bad))
		assert.False(t, ok, bad)
	}
	assert.Equal(t, "a.test", requestHost("http://a.test/x"))
	assert.Empty(t, requestHost("%zz"))
}

type privateResolver struct{}

func (privateResolver) LookupNetIP(context.Context, string, string) ([]netip.Addr, error) {
	return []netip.Addr{netip.MustParseAddr("10.0.0.5")}, nil
}

func TestBlockedRangeAnswerIsCountedAndAudited(t *testing.T) {
	dir := privateDir(t)
	rec := &recordingAudit{}
	s, err := New(Options{
		Policy: Policy{Version: 1, Allow: []string{"priv.test"}},
		Listen: filepath.Join(dir, "l.sock"), Control: filepath.Join(dir, "c.sock"), Audit: rec, Resolver: privateResolver{},
	})
	require.NoError(t, err)
	go s.Serve(t.Context())
	t.Cleanup(func() { s.Close("test") })

	c, err := net.Dial("unix", filepath.Join(dir, "l.sock"))
	require.NoError(t, err)
	defer func() { _ = c.Close() }()
	_, err = io.WriteString(c, "CONNECT priv.test:443 HTTP/1.1\r\nHost: priv.test:443\r\n\r\n")
	require.NoError(t, err)
	resp, err := http.ReadResponse(bufio.NewReader(c), nil)
	require.NoError(t, err)
	assert.Equal(t, http.StatusForbidden, resp.StatusCode)

	st := s.Stats()
	require.Len(t, st.Denied, 1)
	assert.Equal(t, "blocked_range", st.Denied[0].Reason)
	assert.Equal(t, "priv.test", st.Denied[0].Host)
	assert.Equal(t, "blocked_range", rec.first(audit.ActionEgressDenied).Extra["reason"])
}

type recordingAudit struct {
	mu     sync.Mutex
	events []audit.Event
}

func (r *recordingAudit) Emit(_ context.Context, e audit.Event) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.events = append(r.events, e)
	return nil
}

func (r *recordingAudit) first(a audit.Action) audit.Event {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, e := range r.events {
		if e.Action == a {
			return e
		}
	}
	return audit.Event{}
}

func TestDeniedTableOverflowStillAuditsNewPairsWithinABudget(t *testing.T) {
	s := &Server{denied: map[deniedKey]*deniedStat{}, overflowSeen: map[deniedKey]struct{}{}}
	for i := range maxStatEntries {
		assert.True(t, s.noteDenied(fmt.Sprintf("h%d.test", i), "not_allowed"))
	}
	assert.False(t, s.noteDenied("h0.test", "not_allowed"), "a tracked pair is audited once")
	assert.True(t, s.noteDenied("late.test", "not_allowed"), "a new pair after the table filled is still audited")
	assert.False(t, s.noteDenied("late.test", "not_allowed"), "and only once")
	for i := 1; i < overflowAuditBudget; i++ {
		assert.True(t, s.noteDenied(fmt.Sprintf("late%d.test", i), "not_allowed"))
	}
	assert.False(t, s.noteDenied("beyond.test", "not_allowed"), "the extra budget is bounded")
	assert.EqualValues(t, overflowAuditBudget+2, s.deniedLost, "refusals that fit no table are counted")
	assert.True(t, s.truncated)
}

func TestSocketsOfAnotherOwnerAreNotRemoved(t *testing.T) {
	dir := privateDir(t)
	s, err := New(Options{
		Policy: Policy{Version: 1, Allow: []string{"a.example.com"}},
		Listen: filepath.Join(dir, "l.sock"), Control: filepath.Join(dir, "c.sock"), Audit: nopAudit{},
	})
	require.NoError(t, err)
	// Something else takes the path over while the session runs.
	require.NoError(t, os.Remove(filepath.Join(dir, "l.sock")))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "l.sock"), []byte("not ours"), 0o600))
	s.Close("test")
	data, err := os.ReadFile(filepath.Join(dir, "l.sock"))
	require.NoError(t, err)
	assert.Equal(t, "not ours", string(data))
	_, err = os.Stat(filepath.Join(dir, "c.sock"))
	assert.True(t, os.IsNotExist(err), "its own socket is still removed")
}

func TestCredentialSymlinkAndLooseDirectoryAreRefused(t *testing.T) {
	dir := privateDir(t)
	real := filepath.Join(dir, "real")
	require.NoError(t, os.WriteFile(real, []byte("x"), 0o600))
	link := filepath.Join(dir, "link")
	require.NoError(t, os.Symlink(real, link))
	assert.Error(t, (&fileCredential{files: map[string]string{"t": link}}).check(), "a symbolic link is refused")
	assert.NoError(t, (&fileCredential{files: map[string]string{"t": real}}).check())

	loose := filepath.Join(dir, "loose")
	require.NoError(t, os.Mkdir(loose, 0o700))
	require.NoError(t, os.WriteFile(filepath.Join(loose, "tok"), []byte("x"), 0o600))
	require.NoError(t, os.Chmod(loose, 0o770))
	assert.ErrorContains(t, (&fileCredential{files: map[string]string{"t": filepath.Join(loose, "tok")}}).check(), "credential directory")
}
