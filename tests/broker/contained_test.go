//go:build broker

package broker_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/keylatch/keylatch/internal/canary"
	"github.com/keylatch/keylatch/internal/exitcode"
	"github.com/keylatch/keylatch/tests/broker/brokertest"
)

// boundHost is the host the seeded connection binds its key to. The broker CI's
// build maps it to the server below, so the run needs no network.
const boundHost = "api.openai.com"

// upstreamServer stands in for boundHost and records the Authorization header of
// every request it gets.
type upstreamServer struct {
	addr  string
	caPEM []byte

	mu   sync.Mutex
	seen []string
}

func (u *upstreamServer) authorizations() []string {
	u.mu.Lock()
	defer u.mu.Unlock()
	return append([]string(nil), u.seen...)
}

func startUpstream(t *testing.T, host string) *upstreamServer {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "brokertest upstream"}, DNSNames: []string{host},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign, BasicConstraintsValid: true, IsCA: true,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	u := &upstreamServer{caPEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u.mu.Lock()
		u.seen = append(u.seen, r.Header.Get("Authorization"))
		u.mu.Unlock()
		// The answer never repeats what it was sent: the child must not be able to
		// learn the value from it.
		_, _ = io.WriteString(w, `{"ok":true}`)
	}))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	u.addr = srv.Listener.Addr().String()
	return u
}

// TestPlatformsContainedRun runs a command contained through the installed
// broker from a project of the user's. The sandbox helper starts the run as the
// user, the child holds the placeholder, and the broker's egress proxy swaps
// the stored value in toward the bound host. The
// broker CI's build maps the bound host to a server this test runs, which
// records the header it receives: it must be the stored value, exactly, while
// the child saw only the placeholder.
func TestPlatformsContainedRun(t *testing.T) {
	b := brokertest.Setup(t)
	upstream := startUpstream(t, boundHost)
	b.UseTestUpstream(t, boundHost, upstream.addr, upstream.caPEM)
	project, probe, value := containedFixture(t, b)
	// The home of the sandbox appears under this name on every platform; the
	// daemon maps it to the run's private home where the sandbox has no root of
	// its own.
	env := []string{"PROBE_CA_FILE=/home/keylatch/.keylatch/ca-bundle.pem", "PROBE_EXPAND=1"}
	key := brokertest.SeededConnection
	redact := func(s string) string { return strings.ReplaceAll(s, value, "<value>") }

	t.Run("the child holds a placeholder", func(t *testing.T) {
		res := b.RunContained(t, project, env, key, probe, "env", "OPENAI_API_KEY", "KEYLATCH_RUNTIME")
		if res.Code != 0 {
			t.Fatalf("contained run exited %d:\n%s", res.Code, redact(res.Output()))
		}
		if strings.Contains(res.Output(), value) {
			t.Fatal("the real value reached the child")
		}
		lines := strings.Fields(res.Stdout)
		if len(lines) != 2 || !strings.HasPrefix(lines[0], "OPENAI_API_KEY=") || !strings.Contains(lines[0], "klph_") || lines[1] != "KEYLATCH_RUNTIME=contained" {
			t.Fatalf("the child saw %q, want a placeholder and the contained runtime", res.Stdout)
		}
	})

	t.Run("the bound host receives the stored value", func(t *testing.T) {
		before := len(upstream.authorizations())
		res := b.RunContained(t, project, env, key, probe, "request", "GET", "https://"+boundHost+"/v1/models", "-H", "Authorization=Bearer $OPENAI_API_KEY")
		out := redact(res.Output())
		if res.Code != 0 || !strings.Contains(out, "status=200") {
			t.Fatalf("contained run exited %d without the upstream's answer:\n%s", res.Code, out)
		}
		got := upstream.authorizations()[before:]
		if len(got) != 1 || got[0] != "Bearer "+value {
			t.Fatalf("the upstream saw %d request(s); want exactly one carrying the stored value", len(got))
		}
		if strings.Contains(res.Output(), value) {
			t.Fatal("the child received the real value")
		}
	})

	// The launcher scans the project as the user, given tags and no value; the
	// broker confirms what it reports. The decoy in the child's environment is
	// what the broker holds that the child may write, so the run writes it out.
	t.Run("a decoy written into the project is reported", func(t *testing.T) {
		clean := b.RunContained(t, project, env, key, probe, "write", filepath.Join(project, "plain.txt"))
		if clean.Code != 0 || strings.Contains(clean.Output(), "scanned") {
			t.Fatalf("a run that wrote no value was reported (exit %d), so the scan says nothing yet:\n%s", clean.Code, redact(clean.Output()))
		}
		leaked := b.RunContained(t, project, env, key, probe, "dump-env", canary.EnvVarName(key), filepath.Join(project, "decoy.txt"))
		if leaked.Code != exitcode.PolicyDeny || !strings.Contains(leaked.Output(), "decoy.txt") {
			t.Fatalf("a decoy written into the project was not reported (exit %d):\n%s", leaked.Code, redact(leaked.Output()))
		}
		if strings.Contains(leaked.Output(), "not scanned") {
			t.Fatalf("the scan reported that it could not look:\n%s", redact(leaked.Output()))
		}
	})

	t.Run("two runs at once", func(t *testing.T) {
		a, c := filepath.Join(project, "a.running"), filepath.Join(project, "c.running")
		waitA := b.RunContainedAsync(project, env, key, probe, "rendezvous", a, c)
		waitC := b.RunContainedAsync(project, env, key, probe, "rendezvous", c, a)
		resA, errA := waitA()
		resC, errC := waitC()
		if errA != nil || errC != nil {
			t.Fatalf("a run could not start: %v %v", errA, errC)
		}
		var ports []string
		for i, res := range []brokertest.Result{resA, resC} {
			if res.Code != 0 || !strings.Contains(res.Stdout, "met") || strings.Contains(res.Output(), value) {
				other := []brokertest.Result{resA, resC}[1-i]
				t.Fatalf("run %d did not meet the other, so they were not alive together (exit %d):\n%s\nthe other run (exit %d):\n%s", i, res.Code, redact(res.Output()), other.Code, redact(other.Output()))
			}
			for _, f := range strings.Fields(res.Stdout) {
				if p, ok := strings.CutPrefix(f, "proxy="); ok {
					ports = append(ports, p)
				}
			}
		}
		if len(ports) != 2 {
			t.Fatalf("the runs reported proxies %v", ports)
		}
		// A Linux sandbox has a network namespace of its own, so both use the same
		// address there; Seatbelt and a Windows AppContainer have none, and each
		// run's forwarder holds a loopback port of its own.
		same := ports[0] == ports[1]
		if runtime.GOOS == "linux" && !same {
			t.Fatalf("the sandboxes' forwarders are at %v; each should be inside its own namespace at one address", ports)
		}
		if runtime.GOOS != "linux" && same {
			t.Fatalf("both sandboxes' forwarders are at %v; each run needs a loopback port of its own", ports)
		}
	})
}

// containedFixture adopts the seeded connection with a policy that lets a host
// caller run it contained, and returns a project of the user's with the
// probe in it.
func containedFixture(t *testing.T, b *brokertest.Broker) (project, probe, value string) {
	t.Helper()
	b.RequirePresence(t)
	value = containedKey(t)
	b.SeedUserStore(t, value)
	b.WritePolicy(t, brokertest.SeededConnection, `{"schema_version":2,"connection":"`+brokertest.SeededConnection+`","default":"deny","callers":{"host":{"allow":true,"runtimes":["contained"],"approval":"auto"},"human":{"allow":true},"agent":"deny","service":"deny"}}`)
	if res := b.Adopt(t); res.Code != 0 {
		t.Fatalf("broker adopt exited %d:\n%s", res.Code, strings.ReplaceAll(res.Output(), value, "<value>"))
	}
	project = b.ProjectDir(t)
	return project, b.BuildProbe(t, project), value
}

// containedKey returns a key in the shape the provider issues, made at run time
// so no source file holds it.
func containedKey(t *testing.T) string {
	t.Helper()
	raw := make([]byte, 24)
	if _, err := rand.Read(raw); err != nil {
		t.Fatal(err)
	}
	return "sk-proj-" + hex.EncodeToString(raw)
}
