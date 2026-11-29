package gatewayctl_test

import (
	"context"
	"crypto/rand"
	"net"
	"net/http"
	"os"
	"strconv"
	"sync"
	"testing"

	"github.com/keylatch/keylatch/internal/audit"
	"github.com/keylatch/keylatch/internal/backend"
	"github.com/keylatch/keylatch/internal/backend/memory"
	"github.com/keylatch/keylatch/internal/connections"
	"github.com/keylatch/keylatch/internal/gatewayctl"
	"github.com/keylatch/keylatch/internal/llmcontext"
	"github.com/keylatch/keylatch/internal/presence"
	"golang.org/x/net/dns/dnsmessage"
)

// fakeDNS answers every A query with ip for the life of the test, so the
// gateway's SSRF gate resolves a provider host without a network. The gate
// still checks that address against its deny ranges; only the lookup is local.
func fakeDNS(t *testing.T, ip [4]byte) {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		buf := make([]byte, 512)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			var p dnsmessage.Parser
			h, err := p.Start(buf[:n])
			if err != nil {
				continue
			}
			q, err := p.Question()
			if err != nil {
				continue
			}
			msg := dnsmessage.Message{
				Header:    dnsmessage.Header{ID: h.ID, Response: true, RecursionAvailable: true},
				Questions: []dnsmessage.Question{q},
			}
			if q.Type == dnsmessage.TypeA {
				msg.Answers = []dnsmessage.Resource{{
					Header: dnsmessage.ResourceHeader{Name: q.Name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 60},
					Body:   &dnsmessage.AResource{A: ip},
				}}
			}
			if out, err := msg.Pack(); err == nil {
				_, _ = pc.WriteTo(out, addr)
			}
		}
	}()
	prev := net.DefaultResolver
	net.DefaultResolver = &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "udp", pc.LocalAddr().String())
	}}
	t.Cleanup(func() {
		net.DefaultResolver = prev
		_ = pc.Close()
	})
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func selfPID() int { return os.Getpid() }

// isolatedEnv returns a lookup that holds only the given variables, so the test
// never reads the developer's configuration or an agent session's signals.
func isolatedEnv(t *testing.T, extra map[string]string) llmcontext.Lookup {
	t.Helper()
	vars := map[string]string{"KEYLATCH_CONFIG_DIR": t.TempDir()}
	for k, v := range extra {
		vars[k] = v
	}
	return func(k string) string { return vars[k] }
}

func freeAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close() //nolint:errcheck
	return "127.0.0.1:" + strconv.Itoa(ln.Addr().(*net.TCPAddr).Port)
}

// fixedKey returns a signing key source that serves one random key.
func fixedKey(t *testing.T) func(create bool) ([]byte, error) {
	t.Helper()
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}
	return func(bool) ([]byte, error) { return append([]byte(nil), key...), nil }
}

// connectedStore returns an in-memory vault holding one connected provider.
func connectedStore(t *testing.T, provider string) connections.Store {
	t.Helper()
	store := memory.New()
	if _, err := connections.Connect(context.Background(), provider, connections.ConnectOptions{
		Namespace: "default", Account: "default", NonInteractive: true,
		Fields: map[string][]byte{"api_key": []byte("canary-not-shown")},
	}, store); err != nil {
		t.Fatalf("connect %s: %v", provider, err)
	}
	return store
}

// approver records the summaries it was shown and answers with err.
type approver struct {
	mu        sync.Mutex
	err       error
	summaries []string
	events    []audit.Event
	recordErr error
	ctxErrs   []error
}

// record keeps the audit events a service writes.
func (a *approver) record(ctx context.Context, ev audit.Event) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.recordErr != nil {
		return a.recordErr
	}
	a.ctxErrs = append(a.ctxErrs, ctx.Err())
	a.events = append(a.events, ev)
	return nil
}

func (a *approver) approve(_ context.Context, _ presence.Action, summary string) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.summaries = append(a.summaries, summary)
	return a.err
}

// fakeBackends is a BackendOps over an in-memory vault.
type fakeBackends struct {
	mu       sync.Mutex
	chosen   string
	checkErr error
	vault    *memory.Backend
}

var _ gatewayctl.BackendOps = (*fakeBackends)(nil)

func (f *fakeBackends) Current(context.Context) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.chosen, nil
}

func (f *fakeBackends) Choose(_ context.Context, name string) error {
	if _, ok := backend.CanonicalName(name); !ok {
		return gatewayctl.ErrUnknownBackend
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.chosen = name
	return nil
}

func (f *fakeBackends) Check(ctx context.Context) error {
	if f.checkErr != nil {
		return f.checkErr
	}
	if f.vault != nil {
		_, err := f.vault.List(ctx, "default/")
		return err
	}
	return nil
}
