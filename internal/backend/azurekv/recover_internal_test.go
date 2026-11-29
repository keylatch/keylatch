package azurekv

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore"
	"github.com/Azure/azure-sdk-for-go/sdk/security/keyvault/azsecrets"

	"github.com/keylatch/keylatch/internal/backend"
)

// recoverClient answers SetSecret with 409 until recovered, and GetSecret with
// 404 for the first notFoundGets calls after the recovery.
type recoverClient struct {
	recovered    bool
	recoverErr   error
	notFoundGets int
	gets, sets   int
	setAfterErr  error
	getAfterErr  error
	AzureSecretsClient
}

func (c *recoverClient) SetSecret(_ context.Context, _ string, _ azsecrets.SetSecretParameters, _ *azsecrets.SetSecretOptions) (azsecrets.SetSecretResponse, error) {
	c.sets++
	if !c.recovered {
		return azsecrets.SetSecretResponse{}, &azcore.ResponseError{StatusCode: http.StatusConflict}
	}
	return azsecrets.SetSecretResponse{}, c.setAfterErr
}

func (c *recoverClient) RecoverDeletedSecret(context.Context, string, *azsecrets.RecoverDeletedSecretOptions) (azsecrets.RecoverDeletedSecretResponse, error) {
	if c.recoverErr != nil {
		return azsecrets.RecoverDeletedSecretResponse{}, c.recoverErr
	}
	c.recovered = true
	return azsecrets.RecoverDeletedSecretResponse{}, nil
}

func (c *recoverClient) GetSecret(context.Context, string, string, *azsecrets.GetSecretOptions) (azsecrets.GetSecretResponse, error) {
	c.gets++
	if c.getAfterErr != nil {
		return azsecrets.GetSecretResponse{}, c.getAfterErr
	}
	if c.gets <= c.notFoundGets {
		return azsecrets.GetSecretResponse{}, &azcore.ResponseError{StatusCode: http.StatusNotFound}
	}
	return azsecrets.GetSecretResponse{}, nil
}

func openRecover(t *testing.T, c *recoverClient, every, timeout time.Duration) *AzureKeyVaultBackend {
	t.Helper()
	b, err := Open(Options{VaultURL: "https://v.vault.azure.net", Client: c})
	if err != nil {
		t.Fatal(err)
	}
	b.pollEvery, b.pollTimeout = every, timeout
	return b
}

func TestSet_WaitsForADelayedRecovery(t *testing.T) {
	c := &recoverClient{notFoundGets: 3}
	b := openRecover(t, c, time.Millisecond, 5*time.Second)
	if err := b.Set(context.Background(), "k", []byte("v"), backend.Meta{}); err != nil {
		t.Fatal(err)
	}
	if c.gets != 4 || c.sets != 2 {
		t.Fatalf("gets=%d sets=%d, want 4 and 2", c.gets, c.sets)
	}
}

func TestSet_RecoveryTimeoutSaysTheOldValueIsRestored(t *testing.T) {
	c := &recoverClient{notFoundGets: 1 << 30}
	b := openRecover(t, c, time.Millisecond, 20*time.Millisecond)
	err := b.Set(context.Background(), "k", []byte("v"), backend.Meta{})
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("got %v, want a deadline error", err)
	}
	if !strings.Contains(err.Error(), "old value restored") || c.sets != 1 {
		t.Fatalf("error %q (sets=%d) must say the old value is restored and not write", err, c.sets)
	}
}

func TestSet_CancelledMidPoll(t *testing.T) {
	c := &recoverClient{notFoundGets: 1 << 30}
	b := openRecover(t, c, 50*time.Millisecond, time.Minute)
	ctx, cancel := context.WithCancel(context.Background())
	go func() { time.Sleep(20 * time.Millisecond); cancel() }()
	err := b.Set(ctx, "k", []byte("v"), backend.Meta{})
	if !errors.Is(err, context.Canceled) || !strings.Contains(err.Error(), "old value restored") {
		t.Fatalf("got %v", err)
	}
}

func TestSet_ForbiddenRecoverIsReportedAndNothingIsWritten(t *testing.T) {
	c := &recoverClient{recoverErr: &azcore.ResponseError{StatusCode: http.StatusForbidden}}
	b := openRecover(t, c, time.Millisecond, time.Second)
	err := b.Set(context.Background(), "k", []byte("v"), backend.Meta{})
	if !isStatus(err, http.StatusForbidden) || !strings.Contains(err.Error(), "recover deleted secret") {
		t.Fatalf("got %v", err)
	}
	if errors.Is(err, backend.ErrNotFound) || c.sets != 1 {
		t.Fatalf("sets=%d err=%v", c.sets, err)
	}
}

func TestSet_WriteFailureAfterRecoverySaysTheOldValueIsRestored(t *testing.T) {
	c := &recoverClient{setAfterErr: &azcore.ResponseError{StatusCode: http.StatusForbidden}}
	b := openRecover(t, c, time.Millisecond, time.Second)
	err := b.Set(context.Background(), "k", []byte("v"), backend.Meta{})
	if !isStatus(err, http.StatusForbidden) || !strings.Contains(err.Error(), "old value restored") {
		t.Fatalf("got %v", err)
	}
}
