package brokerd

import (
	"context"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keylatch/keylatch/internal/contained"
	"github.com/keylatch/keylatch/internal/control"
	"github.com/keylatch/keylatch/internal/paths"
	"github.com/keylatch/keylatch/internal/placeholder"
)

// userHome builds the home of the partition's user, with the credential
// directories a contained run must never reach and a project inside it, and
// points the broker's own home somewhere else, as a service account's is.
func userHome(t *testing.T) (home, project string) {
	t.Helper()
	home = t.TempDir()
	for _, d := range []string{".ssh", ".aws", "work"} {
		require.NoError(t, os.Mkdir(filepath.Join(home, d), 0o700))
	}
	t.Setenv("HOME", t.TempDir())
	t.Setenv("USERPROFILE", os.Getenv("HOME"))
	return home, filepath.Join(home, "work")
}

// allowContained accepts a policy that lets a host caller run the connection
// contained without an approval, with the filesystem limits in fs (a JSON object
// or empty).
func (w *sessWorld) allowContained(t *testing.T, connection, fs string) {
	t.Helper()
	if fs != "" {
		fs = `,"fs":` + fs
	}
	files := map[string][]byte{
		"policy.json":                      defaultRules(t),
		"policy.d/" + connection + ".json": []byte(`{"schema_version":2,"connection":"` + connection + `","default":"deny"` + fs + `,"callers":{"host":{"allow":true,"runtimes":["contained"],"approval":"auto"},"human":{"allow":true},"agent":"deny","service":"deny"}}`),
	}
	require.NoError(t, w.p.policy.Accept(files, "test"))
}

func containedRequest(project string) control.Request {
	return control.Request{Op: control.OpContained, Run: &control.RunRequest{Connection: "stripe", Command: []string{"true"}, CWD: project}}
}

func withHome(home string) func(*Server) {
	return func(s *Server) {
		s.cfg.Home = func(uint32) (string, error) { return home, nil }
	}
}

func TestPartitionContainedIsConfiguredForItsUser(t *testing.T) {
	home, _ := userHome(t)
	upstream := placeholder.Upstream{Lookup: func(context.Context, string) ([]net.IP, error) { return []net.IP{net.IPv4(203, 0, 113, 7)}, nil }}
	w := newSessWorld(t, func(s *Server) { withHome(home)(s); s.upstream = upstream })
	w.seed(t, "stripe", "secret_key", realStripeKey)

	cc := w.p.sessions.contained
	require.NotNil(t, cc)
	assert.Equal(t, home, cc.Home)
	assert.Equal(t, filepath.Join(w.srv.PartitionDir(sessUID), "runs"), cc.StateDir, "a run's private directories sit in the partition's own state")
	for _, p := range cc.ReadOnly {
		assert.True(t, strings.HasPrefix(p, home+string(filepath.Separator)), "toolchain caches come from the user's home: %s", p)
	}
	v, err := cc.Values(context.Background(), "stripe", "secret_key")
	require.NoError(t, err)
	assert.Equal(t, realStripeKey, string(v), "the value comes from the partition's store")
	addrs, err := cc.Resolver.LookupNetIP(context.Background(), "ip", "api.stripe.com")
	require.NoError(t, err)
	require.Len(t, addrs, 1)
	assert.Equal(t, "203.0.113.7", addrs[0].String(), "the egress proxy resolves through the broker's upstream")
}

func TestPartitionContainedNeedsTheUsersHome(t *testing.T) {
	w := newSessWorld(t, nil)
	assert.Nil(t, w.p.sessions.contained, "no account database, no contained runtime")
	assert.NotEmpty(t, w.p.sessions.containedWhy, "the caller is told why")

	for name, home := range map[string]func(uint32) (string, error){
		"an unknown home":  func(uint32) (string, error) { return "", os.ErrNotExist },
		"an empty home":    func(uint32) (string, error) { return "", nil },
		"a relative home":  func(uint32) (string, error) { return "home/u", nil },
		"a failing lookup": func(uint32) (string, error) { return "/home/u", os.ErrPermission },
	} {
		w = newSessWorld(t, func(s *Server) {
			s.cfg.Home = home
		})
		assert.Nil(t, w.p.sessions.contained, "%s leaves the runtime unavailable instead of guarding the wrong home", name)
		assert.Contains(t, w.p.sessions.containedWhy, "home directory", name)
		assert.NotContains(t, w.p.sessions.containedWhy, "launcher", name)
	}

}

// The deny list protects the home of the user the partition belongs to, not the
// service account's: a request with the user's home as its project, or a policy
// that reads the user's credentials, is refused as it is for an in-user daemon.
func TestPartitionContainedKeepsTheUsersCredentialsOut(t *testing.T) {
	home, project := userHome(t)
	w := newSessWorld(t, withHome(home))
	w.seed(t, "stripe", "secret_key", realStripeKey)

	t.Run("the home and its credential directories are not projects", func(t *testing.T) {
		w.allowContained(t, "stripe", "")
		for _, dir := range []string{home, filepath.Join(home, ".ssh"), filepath.Join(home, ".aws")} {
			resp, _, _ := w.call(t, containedRequest(dir))
			assert.False(t, resp.OK)
			assert.Equal(t, control.CodeRefused, resp.Code, "%s: %s", dir, resp.Error)
			assert.Contains(t, resp.Error, "is not available to contained runs", dir)
		}
	})

	t.Run("a policy cannot mount the user's credentials", func(t *testing.T) {
		reads := []string{"~/.ssh", "~/.aws"}
		if runtime.GOOS != "windows" {
			// A policy names an absolute path in the form of a Unix one.
			reads = append(reads, home+"/.aws")
		}
		for _, read := range reads {
			quoted, err := json.Marshal(read)
			require.NoError(t, err)
			w.allowContained(t, "stripe", `{"read":[`+string(quoted)+`]}`)
			resp, _, _ := w.call(t, containedRequest(project))
			assert.False(t, resp.OK)
			assert.Equal(t, control.CodeRefused, resp.Code, "%s: %s", read, resp.Error)
			assert.Contains(t, resp.Error, "holds credentials and is never mounted", read)
		}
	})

	t.Run("a project beside them is planned", func(t *testing.T) {
		w.allowContained(t, "stripe", "")
		resp, _, _ := w.call(t, containedRequest(project))
		assert.NotContains(t, resp.Error, "is not available to contained runs")
		assert.NotContains(t, resp.Error, "never mounted")
	})
}

// A policy's ~ names the user's home, so a deny entry written as ~/x guards the
// user's x.
func TestPartitionContainedExpandsTildeInTheUsersHome(t *testing.T) {
	home, project := userHome(t)
	require.NoError(t, os.Mkdir(filepath.Join(home, "private"), 0o700))
	w := newSessWorld(t, withHome(home))
	w.seed(t, "stripe", "secret_key", realStripeKey)
	w.allowContained(t, "stripe", `{"deny":["~/private"]}`)

	resp, _, _ := w.call(t, containedRequest(filepath.Join(home, "private")))
	assert.False(t, resp.OK)
	assert.Contains(t, resp.Error, "is not available to contained runs")
	resp, _, _ = w.call(t, containedRequest(project))
	assert.NotContains(t, resp.Error, "is not available to contained runs")
}

// Two partitions, two accounts: each guards its own home.
func TestPartitionContainedGuardsEachUsersOwnHome(t *testing.T) {
	alice, _ := userHome(t)
	bob := t.TempDir()
	require.NoError(t, os.Mkdir(filepath.Join(bob, ".ssh"), 0o700))
	w := newSessWorld(t, func(s *Server) {
		s.cfg.Home = func(uid uint32) (string, error) {
			if uid == sessUID {
				return alice, nil
			}
			return bob, nil
		}
	})
	other, err := w.srv.partition(context.Background(), sessUID+1)
	require.NoError(t, err)
	assert.Equal(t, alice, w.p.sessions.contained.Home)
	assert.Equal(t, bob, other.sessions.contained.Home)
}

// Under the broker the sandbox runs as an account that can open the broker's
// state, so a caller cannot name it, another user's partition or anything that
// leads there as a project or a cache.
func TestPartitionContainedRefusesTheBrokersState(t *testing.T) {
	home, _ := userHome(t)
	w := newSessWorld(t, withHome(home))
	w.seed(t, "stripe", "secret_key", realStripeKey)
	w.allowContained(t, "stripe", "")
	root := w.srv.cfg.StateRoot
	other := w.srv.PartitionDir(sessUID + 1)
	below := filepath.Join(other, "store", "data")
	for _, d := range []string{below, filepath.Join(root, "audit"), filepath.Join(root, "keys")} {
		require.NoError(t, os.MkdirAll(d, 0o700))
	}

	for name, dir := range map[string]string{
		"another partition":             other,
		"the audit directory":           filepath.Join(root, "audit"),
		"the keys":                      filepath.Join(root, "keys"),
		"the state root":                root,
		"the caller's own partition":    w.srv.PartitionDir(sessUID),
		"a place below another's store": below,
		"the parent of the state root":  filepath.Dir(root),
		"a broker directory":            paths.BrokerStateRoots()[0],
	} {
		t.Run(name, func(t *testing.T) {
			resp, _, _ := w.call(t, containedRequest(dir))
			assert.False(t, resp.OK)
			assert.Equal(t, control.CodeRefused, resp.Code, resp.Error)
			assert.Contains(t, resp.Error, "is not available to contained runs")
		})
	}
}

// The sandbox helper starts runs for the accounts the broker serves and no others.
func TestSandboxHelperRangeIsTheBrokersRange(t *testing.T) {
	first := DefaultMinUID
	if runtime.GOOS == "darwin" {
		first = MacFirstUserUID
	}
	assert.Equal(t, first, contained.MinUserUID)
	assert.Equal(t, DefaultMaxUID, contained.MaxUserUID)
}
