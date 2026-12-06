package cli

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/keylatch/keylatch/internal/backend"
	"github.com/keylatch/keylatch/internal/crypto/envelope"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	preflightChildEnv = "KEYLATCH_PREFLIGHT_CHILD_ARGS"
	preflightLogEnv   = "KEYLATCH_PREFLIGHT_SPY_LOG"
	preflightModeEnv  = "KEYLATCH_PREFLIGHT_SPY_MODE"
	preflightMetaPath = "default/ai/openrouter/meta"
	preflightParent   = "default/ai/openrouter"
)

// preflightSpy records every Get and List the run command issues, in order.
type preflightSpy struct {
	backend.Backend
	mu  sync.Mutex
	log *os.File
}

func (s *preflightSpy) record(op, path string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	fmt.Fprintf(s.log, "%s %s\n", op, path)
}

func (s *preflightSpy) Get(ctx context.Context, path string) ([]byte, backend.Meta, error) {
	s.record("Get", path)
	return s.Backend.Get(ctx, path)
}

func (s *preflightSpy) List(ctx context.Context, prefix string) ([]backend.Entry, error) {
	s.record("List", prefix)
	switch os.Getenv(preflightModeEnv) {
	case "listerr":
		return nil, errors.New("spy: list failed")
	case "leafempty":
		// Vault: LIST on a leaf path answers 404, which List maps to nil, nil.
		if prefix == preflightMetaPath {
			return nil, nil
		}
	}
	return s.Backend.List(ctx, prefix)
}

// TestRunPreflightChild is not a real test: it runs `keylatch run` in a child
// test binary with the file backend wrapped by a spy, so its exit code and
// stderr can be observed as main reports them.
func TestRunPreflightChild(t *testing.T) {
	raw := os.Getenv(preflightChildEnv)
	if raw == "" {
		t.Skip("only runs as a child process")
	}
	log, err := os.OpenFile(os.Getenv(preflightLogEnv), os.O_APPEND|os.O_WRONLY|os.O_CREATE, 0o600)
	require.NoError(t, err)

	real := backend.Default
	spied := backend.NewRegistry()
	for _, name := range real.List() {
		f, _ := real.Get(name)
		if name == "file" {
			inner := f
			f = func(ctx context.Context, cfg backend.BackendConfig) (backend.Backend, error) {
				b, err := inner(ctx, cfg)
				if err != nil {
					return nil, err
				}
				return &preflightSpy{Backend: b, log: log}, nil
			}
		}
		require.NoError(t, spied.Register(name, f))
	}
	backend.Default = spied

	root := NewRootCommand()
	args := strings.Split(raw, "\x1f")
	root.SetArgs(args)
	err = root.ExecuteContext(context.Background())
	_ = log.Close()
	os.Exit(ReportError(root, args, err, os.Stderr))
}

func preflightRun(t *testing.T, args ...string) (int, string, []string) {
	return preflightRunMode(t, "", args...)
}

func preflightRunMode(t *testing.T, mode string, args ...string) (code int, stderr string, calls []string) {
	t.Helper()
	if testing.Short() {
		t.Skip("spawns a child test binary")
	}
	logPath := t.TempDir() + "/spy.log"
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestRunPreflightChild$", "-test.count=1") //nolint:gosec // re-executes the test binary itself
	cmd.Env = append(os.Environ(),
		preflightChildEnv+"="+strings.Join(args, "\x1f"),
		preflightLogEnv+"="+logPath,
		preflightModeEnv+"="+mode,
	)
	var errOut bytes.Buffer
	cmd.Stderr = &errOut
	err := cmd.Run()
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		code = ee.ExitCode()
	} else {
		require.NoError(t, err)
	}
	data, _ := os.ReadFile(logPath)
	for _, l := range strings.Split(strings.TrimSpace(string(data)), "\n") {
		if l != "" {
			calls = append(calls, l)
		}
	}
	return code, errOut.String(), calls
}

func TestRunPreflightMissingConnectionNeverDecrypts(t *testing.T) {
	caNewVault(t, envelope.XChaCha20Poly1305)
	for _, rt := range []string{"gateway", "gateway", "minted"} {
		t.Run(rt, func(t *testing.T) {
			code, stderr, calls := preflightRun(t, "run", "openrouter", "--runtime", rt, "--no-daemon-start", "--", "true")
			assert.Equal(t, exitCodeSecretNotFound, code, stderr)
			assert.Contains(t, stderr, `no connection for provider "openrouter" — run: keylatch setup openrouter`)
			assert.Contains(t, calls, "List "+preflightParent)
			assert.Contains(t, calls, "List default/openrouter")
			for _, c := range calls {
				assert.False(t, strings.HasPrefix(c, "Get "), "preflight decrypted: %v", calls)
			}
		})
	}
}

func TestRunPreflightExistingConnectionListsBeforeGet(t *testing.T) {
	f := caNewVault(t, envelope.XChaCha20Poly1305)
	require.NoError(t, newDispatchedStore(f.cfg, f.env).Set(context.Background(),
		preflightMetaPath, []byte(`{}`), backend.Meta{}))
	for _, rt := range []string{"gateway", "gateway", "minted"} {
		t.Run(rt, func(t *testing.T) {
			code, stderr, calls := preflightRun(t, "run", "openrouter", "--runtime", rt, "--no-daemon-start", "--", "true")
			assert.NotEqual(t, exitCodeSecretNotFound, code, stderr)
			require.NotEmpty(t, calls)
			assert.Equal(t, "List "+preflightParent, calls[0], "existence check must be the first backend call")
			// The only Get is connections.Load reading the connection record
			// in the run path; the preflight adds none.
			for _, c := range calls {
				if strings.HasPrefix(c, "Get ") {
					assert.Equal(t, "Get "+preflightMetaPath, c, "calls: %v", calls)
				}
			}
		})
	}
}

// A backend whose leaf LIST is empty (Vault) must not turn an existing
// connection into "no connection".
func TestRunPreflightEmptyLeafListIsNotNotFound(t *testing.T) {
	f := caNewVault(t, envelope.XChaCha20Poly1305)
	require.NoError(t, newDispatchedStore(f.cfg, f.env).Set(context.Background(),
		preflightMetaPath, []byte(`{}`), backend.Meta{}))
	code, stderr, calls := preflightRunMode(t, "leafempty", "run", "openrouter", "--runtime", "gateway", "--no-daemon-start", "--", "true")
	assert.NotEqual(t, exitCodeSecretNotFound, code, stderr)
	assert.NotContains(t, stderr, "no connection for provider")
	assert.NotContains(t, calls, "List "+preflightMetaPath)
}

// A List error is not proof of absence: the run path reports it.
func TestRunPreflightListErrorFallsThrough(t *testing.T) {
	caNewVault(t, envelope.XChaCha20Poly1305)
	code, stderr, _ := preflightRunMode(t, "listerr", "run", "openrouter", "--runtime", "gateway", "--no-daemon-start", "--", "true")
	assert.NotEqual(t, exitCodeSecretNotFound, code, stderr)
	assert.NotContains(t, stderr, "no connection for provider")
}

// fakeLister answers List from a map of prefix -> paths, as a backend with its
// own listing shape would.
type fakeLister struct {
	backend.Backend
	byPrefix map[string][]string
	err      error
}

func (f fakeLister) List(_ context.Context, prefix string) ([]backend.Entry, error) {
	if f.err != nil {
		return nil, f.err
	}
	var out []backend.Entry
	for _, p := range f.byPrefix[prefix] {
		out = append(out, backend.Entry{Meta: backend.Meta{Path: p}, Exists: true})
	}
	return out, nil
}

func TestConnectionAbsentListingShapes(t *testing.T) {
	ctx := context.Background()
	const leaf = preflightMetaPath
	tests := []struct {
		name   string
		b      fakeLister
		path   string
		absent bool
	}{
		{"file shape: full path under the connection directory", fakeLister{byPrefix: map[string][]string{preflightParent: {leaf}}}, leaf, false},
		{"keychain shape: default/<conn>/<field>, no category, no meta", fakeLister{byPrefix: map[string][]string{"default/openrouter": {"default/openrouter/api_key"}}}, leaf, false},
		{"vault shape: parent lists the key, leaf LIST is empty", fakeLister{byPrefix: map[string][]string{preflightParent: {preflightParent + "/meta"}}}, leaf, false},
		{"another connection with a similar name does not count", fakeLister{byPrefix: map[string][]string{preflightParent: {"default/ai/openrouter2/meta"}, "default/openrouter": {"default/openrouter2/api_key"}}}, leaf, true},
		{"empty listings are a definite absence", fakeLister{}, leaf, true},
		{"a List error is never an absence", fakeLister{err: errors.New("boom")}, leaf, false},
		{"a path without a slash does not panic", fakeLister{byPrefix: map[string][]string{"default/openrouter": {"default/openrouter/k"}}}, "meta", false},
		{"a path without a slash and no entries is absent", fakeLister{}, "meta", true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.absent, connectionAbsent(ctx, tc.b, "openrouter", tc.path))
		})
	}
}
