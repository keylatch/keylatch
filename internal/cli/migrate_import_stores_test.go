package cli

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/keylatch/keylatch/internal/brokerapi"
	"github.com/keylatch/keylatch/internal/crypto/envelope"
	"github.com/keylatch/keylatch/internal/exitcode"
	"github.com/keylatch/keylatch/internal/llmcontext"
	"github.com/keylatch/keylatch/internal/migrate"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestDefaultMigrateEnvReadsFromTheHomeDirectory(t *testing.T) {
	home := cdIsolate(t)
	env := migrateEnv()
	assert.Equal(t, home, env.Home)
	assert.Equal(t, runtime.GOOS, env.GOOS)
	assert.NotNil(t, env.Run)
}

func TestExecRunnerReturnsStdoutAndDropsStderr(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("needs a POSIX shell")
	}
	out, err := execRunner(t.Context(), "sh", "-c", "echo found; echo leaked-value >&2")
	require.NoError(t, err)
	assert.Equal(t, "found\n", string(out))

	_, err = execRunner(t.Context(), "sh", "-c", "exit 3")
	assert.Error(t, err)
}

func TestDefaultMigrateStoreReadsAndWritesTheBackend(t *testing.T) {
	newMigrateVault(t, envelope.XChaCha20Poly1305)
	t.Setenv("KEYLATCH_ALLOW_UNSUPPORTED_BACKEND", "file")
	cfg := loadCLIConfig(nil)

	store, err := openMigrateStore(t.Context(), "file", cfg, llmcontext.DefaultLookup)
	require.NoError(t, err)

	_, err = store.Get(t.Context(), "apps/token")
	assert.ErrorIs(t, err, migrate.ErrNotFound)

	require.NoError(t, store.Put(t.Context(), "apps/token", []byte("stored-value")))
	got, err := store.Get(t.Context(), "apps/token")
	require.NoError(t, err)
	assert.Equal(t, "stored-value", string(got))
}

func TestDefaultMigrateStoreReportsAnUnknownBackend(t *testing.T) {
	cdIsolate(t)
	_, err := openMigrateStore(t.Context(), "no-such-backend", loadCLIConfig(nil), llmcontext.DefaultLookup)
	assert.Error(t, err)
}

func TestBrokerImportStoreRefusesItemsWithoutASourceReference(t *testing.T) {
	s := &brokerImportStore{existing: map[string]bool{}}
	assert.ErrorContains(t, s.Put(context.Background(), "apps/a", []byte("v")), "requires a source reference")
	assert.ErrorContains(t, s.PutPlanned(context.Background(), migrate.PlanItem{Path: "apps/a"}, []byte("v")), "requires a source reference")
	assert.Empty(t, s.pending)

	require.NoError(t, s.PutPlanned(context.Background(), migrate.PlanItem{Path: "apps/a", Ref: "env:/x#A"}, []byte("v")))
	require.Len(t, s.pending, 1)
	assert.Equal(t, "env:/x#A", s.pending[0].Source)
}

func TestBrokerImportStoreFlushClearsTheValuesItHeld(t *testing.T) {
	fb := &importBroker{}
	s := &brokerImportStore{c: fb, existing: map[string]bool{}}
	val := []byte("secret-value")
	require.NoError(t, s.PutPlanned(context.Background(), migrate.PlanItem{Path: "apps/a", Ref: "env:/x#A"}, val))
	held := s.pending[0].Value

	require.NoError(t, s.Flush(context.Background()))
	assert.Nil(t, s.pending)
	assert.Equal(t, strings.Repeat("\x00", len(val)), string(held), "the copy sent to the broker is wiped")
	assert.Equal(t, "secret-value", string(val), "the caller's slice is not the one wiped")
}

func TestBrokerImportStoreReportsABrokerThatRefuses(t *testing.T) {
	prevInstalled, prevDial := brokerInstalled, dialBroker
	brokerInstalled = func(llmcontext.Lookup) bool { return true }
	dialBroker = func(llmcontext.Lookup) (brokerCaller, error) { return nil, errors.New("no socket") }
	t.Cleanup(func() { brokerInstalled, dialBroker = prevInstalled, prevDial })

	_, err := openBrokerImportStore(llmcontext.DefaultLookup)
	assert.Error(t, err)
}

type listFailsBroker struct{ resp brokerapi.Response }

func (b listFailsBroker) Call(brokerapi.Request) (brokerapi.Response, error) {
	if b.resp.OK || b.resp.Error != "" || b.resp.Code != "" {
		return b.resp, nil
	}
	return brokerapi.Response{}, errors.New("socket closed")
}

func TestOpenBrokerImportStoreReportsAListThatFails(t *testing.T) {
	prevInstalled, prevDial := brokerInstalled, dialBroker
	brokerInstalled = func(llmcontext.Lookup) bool { return true }
	t.Cleanup(func() { brokerInstalled, dialBroker = prevInstalled, prevDial })

	dialBroker = func(llmcontext.Lookup) (brokerCaller, error) { return listFailsBroker{}, nil }
	_, err := openBrokerImportStore(llmcontext.DefaultLookup)
	require.Error(t, err)
	assert.Equal(t, exitcode.OperationFailed, codedOf(err))
	assert.Contains(t, err.Error(), "socket closed")

	dialBroker = func(llmcontext.Lookup) (brokerCaller, error) {
		return listFailsBroker{resp: brokerapi.Response{Error: "list refused", Code: brokerapi.CodePresenceRequired}}, nil
	}
	_, err = openBrokerImportStore(llmcontext.DefaultLookup)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "list refused")
}

func TestMigrateInventoryReportsASourceThatFails(t *testing.T) {
	dir := t.TempDir()
	mapFile := filepath.Join(dir, "ss.yaml")
	require.NoError(t, os.WriteFile(mapFile, []byte("version: 1\nsources:\n  - {type: secret-service, namespace: apps, service: keylatch-test}\n"), 0o600))
	prev := migrateEnv
	migrateEnv = func() migrate.Env {
		return migrate.Env{Home: dir, GOOS: runtime.GOOS, Run: func(context.Context, string, ...string) ([]byte, error) {
			return nil, errors.New("secret-tool crashed")
		}}
	}
	t.Cleanup(func() { migrateEnv = prev })

	r := cdExec(t, newMigrateInventoryCmd(), nil, "--map", mapFile)
	require.Error(t, r.e)
	assert.Equal(t, exitcode.OperationFailed, codedOf(r.e))
	assert.Contains(t, r.e.Error(), "secret-tool crashed")
	assert.NotContains(t, r.out, "apps/")
}
