package cli

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/keylatch/keylatch/internal/brokerapi"
	"github.com/keylatch/keylatch/internal/brokerd"
	"github.com/keylatch/keylatch/internal/config"
	"github.com/keylatch/keylatch/internal/llmcontext"
	"github.com/keylatch/keylatch/internal/migrate"
	"github.com/keylatch/keylatch/internal/testutil"
)

var importCanary = "canary" + "-import-" + "41d7"

type fakeMigrateStore struct {
	mu   sync.Mutex
	vals map[string][]byte
	puts int
}

func (s *fakeMigrateStore) Get(_ context.Context, p string) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	v, ok := s.vals[p]
	if !ok {
		return nil, migrate.ErrNotFound
	}
	return append([]byte(nil), v...), nil
}

func (s *fakeMigrateStore) Put(_ context.Context, p string, v []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.puts++
	s.vals[p] = append([]byte(nil), v...)
	return nil
}

type migrateFixture struct {
	dir     string
	store   *fakeMigrateStore
	plan    string
	mapFile string
}

func newMigrateFixture(t *testing.T) *migrateFixture {
	t.Helper()
	testutil.SetupHermeticConfig(t)
	testutil.ClearLLMSessionEnv(t)
	dir := t.TempDir()
	f := &migrateFixture{dir: dir, store: &fakeMigrateStore{vals: map[string][]byte{}}, plan: filepath.Join(dir, "plan.json")}
	if err := os.WriteFile(filepath.Join(dir, "app.env"), []byte("TOKEN_A="+importCanary+"\nTOKEN_B="+importCanary+"-b\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	mapFile := filepath.Join(dir, "map.yaml")
	f.mapFile = mapFile
	if err := os.WriteFile(mapFile, []byte("version: 1\nsources:\n  - {type: env-file, namespace: apps, glob: \""+filepath.ToSlash(filepath.Join(dir, "*.env"))+"\"}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	prevEnv, prevOpen := migrateEnv, openMigrateStore
	migrateEnv = func() migrate.Env { return migrate.Env{Home: dir} }
	openMigrateStore = func(context.Context, string, config.Config, llmcontext.Lookup) (migrate.Store, error) {
		return f.store, nil
	}
	t.Cleanup(func() { migrateEnv, openMigrateStore = prevEnv, prevOpen })
	if r := cdExec(t, newMigrateInventoryCmd(), nil, "--map", mapFile, "--out", f.plan); r.e != nil {
		t.Fatalf("inventory: %v\n%s%s", r.e, r.out, r.err)
	}
	return f
}

func runMigrateCLI(t *testing.T, stdin string, args ...string) (string, error) {
	t.Helper()
	cmd := NewRootCommand()
	var out bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetErr(&out)
	cmd.SetIn(strings.NewReader(stdin))
	cmd.SetArgs(append([]string{"setup", "vault"}, args...))
	err := cmd.ExecuteContext(context.Background())
	return out.String(), err
}

func runDrill(t *testing.T, stdin string, args ...string) (string, error) {
	t.Helper()
	cmd := NewRootCommand()
	var out bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetErr(&out)
	cmd.SetIn(strings.NewReader(stdin))
	cmd.SetArgs(append([]string{"drill"}, args...))
	err := cmd.ExecuteContext(context.Background())
	return out.String(), err
}

func TestDescribePlanCapsTheList(t *testing.T) {
	var items []migrate.PlanItem
	for i := 0; i < 30; i++ {
		items = append(items, migrate.PlanItem{Ref: "env:/a#K", Source: "env-file", Path: "apps/k"})
	}
	if got := describePlan(migrate.Plan{Items: items}); !strings.Contains(got, "and 5 more") {
		t.Fatalf("describePlan = %q", got)
	}
}

type importBroker struct {
	listed  []brokerapi.Entry
	imports []brokerapi.Request
	tamper  bool
	failing bool
}

func (b *importBroker) Call(req brokerapi.Request) (brokerapi.Response, error) {
	switch req.Op {
	case brokerapi.OpSecretList:
		return brokerapi.Response{OK: true, Entries: b.listed}, nil
	case brokerapi.OpPresenceBegin:
		d := req.Target.Digest()
		return brokerapi.Response{OK: true, Proof: &brokerapi.Proof{ID: strings.Repeat("ab", 32), Digest: d, Method: "test"}}, nil
	case brokerapi.OpMigrateSources:
		if b.failing {
			return brokerapi.Response{}, errors.New("socket closed")
		}
		b.imports = append(b.imports, req)
		macs := map[string]string{}
		for _, it := range req.Items {
			macs[it.Path] = brokerd.KeyedHash(req.Nonce, it.Path, it.Value)
			if b.tamper {
				macs[it.Path] = "00"
			}
		}
		return brokerapi.Response{OK: true, MACs: macs}, nil
	}
	return brokerapi.Response{}, errors.New("unexpected op")
}

func TestBrokerImportStoreBatchesOneRequest(t *testing.T) {
	fb := &importBroker{listed: []brokerapi.Entry{{Path: "apps/token_a"}}}
	prevInstalled, prevDial := brokerInstalled, dialBroker
	brokerInstalled = func(llmcontext.Lookup) bool { return true }
	dialBroker = func(llmcontext.Lookup) (brokerCaller, error) { return fb, nil }
	t.Cleanup(func() { brokerInstalled, dialBroker = prevInstalled, prevDial })

	store, err := openBrokerImportStore(llmcontext.DefaultLookup)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if _, err := store.Get(ctx, "apps/token_a"); !errors.Is(err, migrate.ErrUnreadable) {
		t.Fatalf("existing item: %v", err)
	}
	if _, err := store.Get(ctx, "apps/new"); !errors.Is(err, migrate.ErrNotFound) {
		t.Fatalf("new item: %v", err)
	}
	res := migrate.Import(ctx, migrate.Plan{Version: 1, Items: []migrate.PlanItem{
		{Name: "a", Source: "gh", Ref: "env:" + writeTempEnv(t, "A=1\nB=2\n") + "#A", Path: "apps/token_a"},
		{Name: "b", Source: "gh", Ref: "env:" + writeTempEnv(t, "A=1\nB=2\n") + "#B", Path: "apps/b"},
	}}, migrate.Env{}, store, migrate.ImportOptions{})
	if res.Written != 1 || res.Unchanged != 1 || len(fb.imports) != 1 || len(fb.imports[0].Items) != 1 {
		t.Fatalf("import: %+v requests %d", res, len(fb.imports))
	}
	item := fb.imports[0].Items[0]
	if !strings.HasPrefix(item.Source, "env:") || !strings.HasSuffix(item.Source, "#B") || item.Path != "apps/b" {
		t.Fatalf("source and destination were not retained: %+v", item)
	}
	if action, summary := fb.imports[0].Describe(); action != "migrate.import" || !strings.Contains(summary, strconv.QuoteToASCII(item.Source)) || !strings.Contains(summary, item.Path) {
		t.Fatalf("broker import review omitted source or destination: %s %s", action, summary)
	}

	fb.tamper = true
	store, _ = openBrokerImportStore(llmcontext.DefaultLookup)
	res = migrate.Import(ctx, migrate.Plan{Version: 1, Items: []migrate.PlanItem{{Name: "b", Source: "gh", Ref: "env:" + writeTempEnv(t, "B=2\n") + "#B", Path: "apps/c"}}}, migrate.Env{}, store, migrate.ImportOptions{})
	if res.Failed != 1 {
		t.Fatalf("a mismatching broker hash was accepted: %+v", res)
	}
	fb.tamper, fb.failing = false, true
	store, _ = openBrokerImportStore(llmcontext.DefaultLookup)
	res = migrate.Import(ctx, migrate.Plan{Version: 1, Items: []migrate.PlanItem{{Name: "b", Source: "gh", Ref: "env:" + writeTempEnv(t, "B=2\n") + "#B", Path: "apps/d"}}}, migrate.Env{}, store, migrate.ImportOptions{})
	if res.Failed != 1 {
		t.Fatalf("a failed broker request was accepted: %+v", res)
	}
}

func writeTempEnv(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "x.env")
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestBrokerImportStoreNeedsBroker(t *testing.T) {
	prev := brokerInstalled
	brokerInstalled = func(llmcontext.Lookup) bool { return false }
	t.Cleanup(func() { brokerInstalled = prev })
	if _, err := openBrokerImportStore(llmcontext.DefaultLookup); err == nil {
		t.Fatal("no broker accepted")
	}
}
