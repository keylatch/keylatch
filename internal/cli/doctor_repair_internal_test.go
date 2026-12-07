package cli

// Internal test package so the tests can reach runDoctorRepair and the
// repairableChecks/repairs tables.

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/keylatch/keylatch/internal/crypto/kek"
	"github.com/keylatch/keylatch/internal/doctor"
	"github.com/keylatch/keylatch/internal/llmcontext"
	"github.com/keylatch/keylatch/internal/oskeystore"
	"github.com/keylatch/keylatch/internal/oskeystore/oskeystoretest"
	"github.com/keylatch/keylatch/internal/testutil"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

var noEnv = func(string) string { return "" }

// withMockedStdin temporarily replaces the shared readLine() scanner with
// one reading from input, restoring it on test cleanup.
func withMockedStdin(t *testing.T, input string) {
	t.Helper()
	oldScannerFn := stdinScannerFn
	t.Cleanup(func() {
		stdinScannerFn = oldScannerFn
		scannerOnce = &sync.Once{}
		sharedScanner = nil
	})
	scannerOnce = &sync.Once{}
	sharedScanner = nil
	stdinScannerFn = func() *bufio.Scanner {
		return bufio.NewScanner(strings.NewReader(input))
	}
}

// registerRepair adds a repairable check for one test.
func registerRepair(t *testing.T, name string, fn func(ctx context.Context, stdout, stderr io.Writer, env llmcontext.Lookup) error) {
	t.Helper()
	repairableChecks[name] = "Repair " + name + "?"
	repairs[name] = fn
	t.Cleanup(func() {
		delete(repairableChecks, name)
		delete(repairs, name)
	})
}

func TestRunDoctorRepair_HealthyCheck_Skipped(t *testing.T) {
	report := doctor.Report{Checks: []doctor.Status{{Name: "bootstrap.keyring", OK: true}}}

	var stdout, stderr bytes.Buffer
	got := runDoctorRepair(context.Background(), &stdout, &stderr, report, noEnv, true)

	assert.Empty(t, stdout.String())
	assert.Empty(t, stderr.String())
	assert.Equal(t, report, got, "healthy-only report must be returned unchanged")
}

func TestRunDoctorRepair_NonRepairableCheck_PrintsTheFixHint(t *testing.T) {
	report := doctor.Report{Checks: []doctor.Status{
		{Name: "backend.file", OK: false, Detail: "vault_dir not found", Fix: "Run `keylatch setup` to create the vault directory."},
		{Name: "backend.kek", OK: true, Warn: true},
	}}

	var stdout, stderr bytes.Buffer
	got := runDoctorRepair(context.Background(), &stdout, &stderr, report, noEnv, true)

	assert.Contains(t, stdout.String(), "[no automated repair] backend.file: run: Run `keylatch setup`")
	assert.Contains(t, stdout.String(), "[no automated repair] backend.kek\n")
	assert.Empty(t, stderr.String())
	assert.Equal(t, report, got, "no repair attempted -> report unchanged")
}

func TestRunDoctorRepair_DeclinedPromptSkipsTheRepair(t *testing.T) {
	withMockedStdin(t, "n\n")
	called := false
	registerRepair(t, "test.check", func(context.Context, io.Writer, io.Writer, llmcontext.Lookup) error {
		called = true
		return nil
	})
	report := doctor.Report{Checks: []doctor.Status{{Name: "test.check", OK: true, Warn: true}}}

	var stdout, stderr bytes.Buffer
	got := runDoctorRepair(context.Background(), &stdout, &stderr, report, noEnv, false)

	assert.False(t, called)
	assert.Contains(t, stdout.String(), "Repair test.check? [y/N]:")
	assert.Contains(t, stdout.String(), "skipped test.check")
	assert.Equal(t, report, got)
}

func TestRunDoctorRepair_FailedRepairIsReportedNotFatal(t *testing.T) {
	registerRepair(t, "test.check", func(context.Context, io.Writer, io.Writer, llmcontext.Lookup) error {
		return errors.New("boom")
	})
	report := doctor.Report{Checks: []doctor.Status{{Name: "test.check", OK: true, Warn: true}}}

	var stdout, stderr bytes.Buffer
	got := runDoctorRepair(context.Background(), &stdout, &stderr, report, noEnv, true)

	assert.Contains(t, stderr.String(), "repair test.check failed: boom")
	assert.NotContains(t, stdout.String(), "repaired test.check")
	assert.Equal(t, report, got, "failed repair -> no re-run")
}

func TestRunDoctorRepair_ConfirmedRepairRerunsDoctor(t *testing.T) {
	withMockedStdin(t, "y\n")
	registerRepair(t, "test.check", func(context.Context, io.Writer, io.Writer, llmcontext.Lookup) error { return nil })
	dir := t.TempDir()
	env := func(k string) string {
		if k == "KEYLATCH_CONFIG_DIR" {
			return dir
		}
		return ""
	}
	report := doctor.Report{Checks: []doctor.Status{{Name: "test.check", OK: true, Warn: true}}}

	var stdout, stderr bytes.Buffer
	got := runDoctorRepair(context.Background(), &stdout, &stderr, report, env, false)

	assert.Contains(t, stdout.String(), "repaired test.check")
	assert.NotEqual(t, report, got, "the report is the fresh doctor run")
}

func TestRepairableChecks_OnlyKeychainChecks(t *testing.T) {
	assert.Len(t, repairableChecks, 2)
	assert.Contains(t, repairableChecks["keychain.items"], "Move and re-own Keylatch's keychain items for this binary (one macOS prompt per item)?")
	assert.Contains(t, repairs, "keychain.items")
	assert.Equal(t, "Protect the vault identity with the login keychain password (one macOS prompt per item)?", repairableChecks["keychain.vault_identity"])
	assert.Contains(t, repairs, "keychain.vault_identity")
}

func TestRepairVaultIdentity(t *testing.T) {
	prev := protectVaultIdentities
	t.Cleanup(func() { protectVaultIdentities = prev })

	protectVaultIdentities = func(context.Context, kek.IdentityCheck) (int, kek.IdentityReport, error) {
		return 2, kek.IdentityReport{}, nil
	}
	var stdout, stderr bytes.Buffer
	require.NoError(t, repairVaultIdentity(context.Background(), &stdout, &stderr, noEnv))
	assert.Contains(t, stdout.String(), "protected 2 vault identity item(s)")

	protectVaultIdentities = func(context.Context, kek.IdentityCheck) (int, kek.IdentityReport, error) {
		return 0, kek.IdentityReport{}, oskeystore.ErrDenied
	}
	stdout.Reset()
	err := repairVaultIdentity(context.Background(), &stdout, &stderr, noEnv)
	require.ErrorIs(t, err, oskeystore.ErrDenied)
	assert.Contains(t, stderr.String(), "from Terminal on this Mac, not over SSH")
	assert.Empty(t, stdout.String())

	protectVaultIdentities = func(context.Context, kek.IdentityCheck) (int, kek.IdentityReport, error) {
		return 0, kek.IdentityReport{}, errors.New("boom")
	}
	stderr.Reset()
	require.EqualError(t, repairVaultIdentity(context.Background(), &stdout, &stderr, noEnv), "boom")
	assert.Contains(t, stderr.String(), "protect the vault identity: boom")
}

// setRecorder records the services written through the plain store.
type setRecorder struct {
	oskeystore.Store
	sets []string
}

func (r *setRecorder) Set(ctx context.Context, service, account string, value []byte) error {
	r.sets = append(r.sets, service)
	return r.Store.Set(ctx, service, account, value)
}

func (r *setRecorder) Readable(ctx context.Context, service, account string) error {
	return oskeystore.Readable(ctx, r.Store, oskeystore.Item{Service: service, Account: account})
}

// failSecondSet fails the second Set, as an interrupted re-own does between the delete and the new item.
type failSecondSet struct {
	*oskeystoretest.Fake
	sets int
}

func (s *failSecondSet) Set(ctx context.Context, service, account string, v []byte) error {
	s.sets++
	if s.sets == 2 {
		return errors.New("interrupted")
	}
	return s.Fake.Set(ctx, service, account, v)
}

// One keychain, two views: a repair through the plain store never creates or re-creates the identity,
// and the identity's own store finishes an interrupted re-own in the same pass.
func TestRepairKeychainItems_FinishesAnInterruptedIdentityReownOnlyThroughItsOwnStore(t *testing.T) {
	ctx := context.Background()
	f, prompt := oskeystoretest.NewPair()
	rec := &setRecorder{Store: f}
	withKeystore(t, rec)
	env, _ := repairEnv(t)
	protected := oskeystore.Item{Service: oskeystore.ServiceProtectedVaultIdentity, Account: "vault-0123456789abcdef"}
	require.NoError(t, prompt.Set(ctx, protected.Service, protected.Account, []byte("v")))
	require.Error(t, oskeystore.Reown(ctx, &failSecondSet{Fake: prompt}, protected))
	_, err := f.Get(ctx, protected.Service, protected.Account)
	require.ErrorIs(t, err, oskeystore.ErrNotFound)
	rec.sets = nil

	prev := protectVaultIdentities
	t.Cleanup(func() { protectVaultIdentities = prev })
	protectVaultIdentities = func(ctx context.Context, _ kek.IdentityCheck) (int, kek.IdentityReport, error) {
		n, err := oskeystore.ResumeReown(ctx, prompt)
		return n, kek.IdentityReport{}, err
	}

	var stdout, stderr bytes.Buffer
	require.NoError(t, repairKeychainItems(ctx, &stdout, &stderr, env))
	assert.Empty(t, rec.sets, "nothing was written through the plain store")
	assert.Contains(t, stdout.String(), "protected 1 vault identity item(s)")
	p, err := oskeystore.ProtectionOf(ctx, f, protected)
	require.NoError(t, err)
	assert.Equal(t, oskeystore.ProtectionPasswordOnRead, p)
	left, err := f.List(ctx, oskeystore.ReownService)
	require.NoError(t, err)
	assert.Empty(t, left)
}

func TestRepairKeychainItems_NeverRecreatesAnIdentityThroughThePlainStore(t *testing.T) {
	ctx := context.Background()
	f, prompt := oskeystoretest.NewPair()
	rec := &setRecorder{Store: f}
	withKeystore(t, rec)
	env, _ := repairEnv(t)
	protected := oskeystore.Item{Service: oskeystore.ServiceProtectedVaultIdentity, Account: "vault-0123456789abcdef"}
	plain := oskeystore.Item{Service: oskeystore.ServiceVaultIdentity, Account: "vault-0123456789abcdef"}
	require.NoError(t, prompt.Set(ctx, protected.Service, protected.Account, []byte("v")))
	require.NoError(t, f.Set(ctx, plain.Service, plain.Account, []byte("v")))
	f.Foreign(plain)
	f.Foreign(protected)
	rec.sets = nil

	var stdout, stderr bytes.Buffer
	require.NoError(t, repairKeychainItems(ctx, &stdout, &stderr, env))
	assert.Empty(t, rec.sets, "nothing was written through the plain store")
	assert.ErrorIs(t, f.Readable(ctx, protected.Service, protected.Account), oskeystore.ErrDenied)
	assert.ErrorIs(t, f.Readable(ctx, plain.Service, plain.Account), oskeystore.ErrDenied)
	p, err := oskeystore.ProtectionOf(ctx, f, protected)
	require.NoError(t, err)
	assert.Equal(t, oskeystore.ProtectionPasswordOnRead, p)
	assert.Zero(t, f.Prompts())
}

func TestRepairKeychainItems_ReportsAFailedIdentityProtection(t *testing.T) {
	f := oskeystoretest.NewFake()
	withKeystore(t, f)
	env, _ := repairEnv(t)
	prev := protectVaultIdentities
	t.Cleanup(func() { protectVaultIdentities = prev })

	protectVaultIdentities = func(context.Context, kek.IdentityCheck) (int, kek.IdentityReport, error) {
		return 0, kek.IdentityReport{}, errors.New("boom")
	}
	var stdout, stderr bytes.Buffer
	require.Error(t, repairKeychainItems(context.Background(), &stdout, &stderr, env))
	assert.Contains(t, stderr.String(), "protect the vault identity: boom")

	protectVaultIdentities = func(context.Context, kek.IdentityCheck) (int, kek.IdentityReport, error) {
		return 0, kek.IdentityReport{}, &oskeystore.UnavailableError{Reason: "none"}
	}
	stderr.Reset()
	require.NoError(t, repairKeychainItems(context.Background(), &stdout, &stderr, env), "no password-protected store here is not a failure")
	assert.Empty(t, stderr.String())
}

type countingIdentityStore struct {
	*testutil.MemoryIdentityStore
	loads int
}

func (c *countingIdentityStore) Load(account string) ([]byte, error) {
	c.loads++
	return c.MemoryIdentityStore.Load(account)
}

// repairEnv points the vault identity at a keyring reference held in a counting store.
func repairEnv(t *testing.T) (llmcontext.Lookup, *countingIdentityStore) {
	t.Helper()
	dir := t.TempDir()
	idPath := filepath.Join(dir, "identity")
	store := &countingIdentityStore{MemoryIdentityStore: testutil.NewMemoryIdentityStore()}
	require.NoError(t, store.Store("vault-0123456789abcdef", []byte("identity-bytes")))
	require.NoError(t, os.WriteFile(idPath+".keyring", []byte(`{"store":"memory","account":"vault-0123456789abcdef"}`), 0o600))
	prev := identityStoreForRepair
	identityStoreForRepair = func() kek.IdentityStore { return store }
	t.Cleanup(func() { identityStoreForRepair = prev })
	return func(k string) string {
		if k == "KEYLATCH_KEYRING_IDENTITY_PATH" {
			return idPath
		}
		return ""
	}, store
}

func TestRepairKeychainItems_MovesAndReowns(t *testing.T) {
	ctx := context.Background()
	f := oskeystoretest.NewFake()
	withKeystore(t, f)
	env, ids := repairEnv(t)

	// A file key an older release left, a gateway credential in the inbox, an interrupted
	// re-own, and an item another build created.
	require.NoError(t, f.Set(ctx, oskeystore.LegacyServiceVaultKEK, "file-account", []byte("00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff")))
	require.NoError(t, f.Set(ctx, oskeystore.LegacyServiceBackend, "op-sa", []byte("sa-token")))
	require.NoError(t, f.Set(ctx, "dev.keylatch.reown", oskeystore.ServiceSecret+"\nlost/item", []byte("rescued")))
	require.NoError(t, f.Set(ctx, oskeystore.ServiceSecret, "other/item", []byte("old-build")))
	f.Foreign(oskeystore.Item{Service: oskeystore.ServiceSecret, Account: "other/item"})
	f.ApprovePrompts(true)

	var stdout, stderr bytes.Buffer
	require.NoError(t, repairKeychainItems(ctx, &stdout, &stderr, env))
	assert.Empty(t, stderr.String())
	assert.Zero(t, ids.loads, "doctor does not load the identity: a load moves an old copy without checking it")

	got, err := f.Get(ctx, oskeystore.ServiceSecret, "lost/item")
	require.NoError(t, err)
	assert.Equal(t, "rescued", string(got), "the interrupted re-own finished")
	got, err = f.Get(ctx, oskeystore.ServiceGatewayCredential, "op-sa")
	require.NoError(t, err)
	assert.Equal(t, "sa-token", string(got))
	got, err = f.Get(ctx, oskeystore.ServiceFileKEK, oskeystore.FileKEKAccount)
	require.NoError(t, err)
	assert.NotEmpty(t, got)
	assert.NoError(t, oskeystore.Readable(ctx, f, oskeystore.Item{Service: oskeystore.ServiceSecret, Account: "other/item"}), "the foreign item is ours again")
	for _, svc := range []string{oskeystore.LegacyServiceVaultKEK, oskeystore.LegacyServiceBackend, "dev.keylatch.reown"} {
		left, err := f.List(ctx, svc)
		require.NoError(t, err)
		assert.Empty(t, left, svc)
	}
	assert.Contains(t, stdout.String(), "moved gateway credential op-sa")
	assert.Contains(t, stdout.String(), "re-owned "+oskeystore.ServiceSecret+" item")
}

func TestRepairKeychainItems_ReportsEachFailureAndContinues(t *testing.T) {
	ctx := context.Background()
	f := oskeystoretest.NewFake()
	withKeystore(t, f)
	env, _ := repairEnv(t)
	require.NoError(t, f.Set(ctx, oskeystore.LegacyServiceBackend, "op-sa", []byte("sa-token")))
	require.NoError(t, f.Set(ctx, oskeystore.ServiceSecret, "other/item", []byte("old-build")))
	f.Foreign(oskeystore.Item{Service: oskeystore.ServiceSecret, Account: "other/item"})
	f.ApprovePrompts(true)
	f.FailNext("list", oskeystore.ErrDenied) // the interrupted re-own scan

	var stdout, stderr bytes.Buffer
	err := repairKeychainItems(ctx, &stdout, &stderr, env)
	require.Error(t, err)
	assert.Contains(t, stderr.String(), "finish interrupted re-owns")
	assert.Contains(t, stderr.String(), "from Terminal on this Mac, not over SSH")
	assert.Contains(t, stdout.String(), "moved gateway credential op-sa", "later steps still ran")
	assert.Contains(t, stdout.String(), "re-owned "+oskeystore.ServiceSecret+" item")
}

func TestRepairKeychainItems_UnavailableKeychain(t *testing.T) {
	prev := openOSKeystore
	openOSKeystore = func() (oskeystore.Store, error) { return nil, &oskeystore.UnavailableError{Reason: "no keychain here"} }
	t.Cleanup(func() { openOSKeystore = prev })
	err := repairKeychainItems(context.Background(), io.Discard, io.Discard, noEnv)
	require.EqualError(t, err, "no keychain here")
}

func TestRepairKeychainItems_AReownThatFailsKeepsTheValue(t *testing.T) {
	ctx := context.Background()
	f := oskeystoretest.NewFake()
	withKeystore(t, f)
	env, _ := repairEnv(t)
	require.NoError(t, f.Set(ctx, oskeystore.ServiceSecret, "other/item", []byte("old-build")))
	f.Foreign(oskeystore.Item{Service: oskeystore.ServiceSecret, Account: "other/item"})
	f.ApprovePrompts(true)
	f.FailNext("set", errors.New("keychain locked"))

	var stdout, stderr bytes.Buffer
	err := repairKeychainItems(ctx, &stdout, &stderr, env)
	require.Error(t, err)
	assert.Contains(t, stderr.String(), "re-own "+oskeystore.ServiceSecret+" item: keychain locked")
}
