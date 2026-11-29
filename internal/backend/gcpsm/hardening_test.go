package gcpsm_test

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	secretmanager "cloud.google.com/go/secretmanager/apiv1"
	secretmanagerpb "cloud.google.com/go/secretmanager/apiv1/secretmanagerpb"
	"github.com/googleapis/gax-go/v2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/keylatch/keylatch/internal/backend"
	"github.com/keylatch/keylatch/internal/backend/gcpsm"
)

// versionedFake keeps every added version and answers like the service:
// AddSecretVersion on a missing secret is NotFound, CreateSecret on an
// existing one is AlreadyExists. arrivals, when set, holds each first
// AddSecretVersion on a missing secret until all writers have tried it, so
// every writer then races to create the secret.
type versionedFake struct {
	mu       sync.Mutex
	versions map[string][][]byte
	arrivals *sync.WaitGroup
}

func (f *versionedFake) AddSecretVersion(_ context.Context, req *secretmanagerpb.AddSecretVersionRequest, _ ...gax.CallOption) (*secretmanagerpb.SecretVersion, error) {
	name := req.GetParent()
	f.mu.Lock()
	_, ok := f.versions[name]
	f.mu.Unlock()
	if !ok && f.arrivals != nil {
		f.arrivals.Done()
		f.arrivals.Wait()
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if !ok {
		return nil, status.Error(codes.NotFound, "no such secret")
	}
	f.versions[name] = append(f.versions[name], req.GetPayload().GetData())
	return &secretmanagerpb.SecretVersion{}, nil
}

func (f *versionedFake) CreateSecret(_ context.Context, req *secretmanagerpb.CreateSecretRequest, _ ...gax.CallOption) (*secretmanagerpb.Secret, error) {
	name := req.GetParent() + "/secrets/" + req.GetSecretId()
	f.mu.Lock()
	defer f.mu.Unlock()
	if _, ok := f.versions[name]; ok {
		return nil, status.Error(codes.AlreadyExists, "secret exists")
	}
	f.versions[name] = nil
	return &secretmanagerpb.Secret{}, nil
}

func (f *versionedFake) AccessSecretVersion(_ context.Context, req *secretmanagerpb.AccessSecretVersionRequest, _ ...gax.CallOption) (*secretmanagerpb.AccessSecretVersionResponse, error) {
	name := strings.TrimSuffix(req.GetName(), "/versions/latest")
	f.mu.Lock()
	defer f.mu.Unlock()
	vs := f.versions[name]
	if len(vs) == 0 {
		return nil, status.Error(codes.NotFound, "no version")
	}
	return &secretmanagerpb.AccessSecretVersionResponse{Payload: &secretmanagerpb.SecretPayload{Data: vs[len(vs)-1]}}, nil
}

func (*versionedFake) DeleteSecret(context.Context, *secretmanagerpb.DeleteSecretRequest, ...gax.CallOption) error {
	return nil
}

func (*versionedFake) ListSecrets(context.Context, *secretmanagerpb.ListSecretsRequest, ...gax.CallOption) *secretmanager.SecretIterator {
	return nil
}

func (*versionedFake) Close() error { return nil }

// Two writers that both see the secret missing must both succeed: the loser of
// the create adds its value as a version instead of failing.
func TestSetRacingCreatesAddsAVersion(t *testing.T) {
	const writers = 8
	fake := &versionedFake{versions: map[string][][]byte{}, arrivals: &sync.WaitGroup{}}
	fake.arrivals.Add(writers)
	b, err := gcpsm.Open(context.Background(), gcpsm.Options{ProjectID: "p", Client: fake})
	require.NoError(t, err)

	var wg sync.WaitGroup
	errs := make(chan error, writers)
	for i := range writers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			errs <- b.Set(context.Background(), "shared", fmt.Appendf(nil, "v%d", i), backend.Meta{})
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		require.NoError(t, err)
	}
	fake.mu.Lock()
	assert.Len(t, fake.versions["projects/p/secrets/shared"], writers)
	fake.mu.Unlock()
	_, _, err = b.Get(context.Background(), "shared")
	require.NoError(t, err)
}

// countingClient records that a call reached the service.
type countingClient struct {
	versionedFake
	calls int
}

func (c *countingClient) AccessSecretVersion(ctx context.Context, req *secretmanagerpb.AccessSecretVersionRequest, o ...gax.CallOption) (*secretmanagerpb.AccessSecretVersionResponse, error) {
	c.calls++
	return c.versionedFake.AccessSecretVersion(ctx, req, o...)
}

func (c *countingClient) AddSecretVersion(ctx context.Context, req *secretmanagerpb.AddSecretVersionRequest, o ...gax.CallOption) (*secretmanagerpb.SecretVersion, error) {
	c.calls++
	return c.versionedFake.AddSecretVersion(ctx, req, o...)
}

func (c *countingClient) DeleteSecret(ctx context.Context, req *secretmanagerpb.DeleteSecretRequest, o ...gax.CallOption) error {
	c.calls++
	return c.versionedFake.DeleteSecret(ctx, req, o...)
}

// A name outside the secret ID alphabet is refused before any call, so a "/"
// cannot address another resource under the project.
func TestNamesOutsideTheSecretIDAlphabetAreRefused(t *testing.T) {
	c := &countingClient{versionedFake: versionedFake{versions: map[string][][]byte{}}}
	b, err := gcpsm.Open(context.Background(), gcpsm.Options{ProjectID: "p", Client: c})
	require.NoError(t, err)
	ctx := context.Background()

	for _, name := range []string{"", "a/b", "../x", "secrets/x/versions/1", "has space", "dot.ed", strings.Repeat("a", 256)} {
		_, _, err := b.Get(ctx, name)
		require.Error(t, err, name)
		assert.NotErrorIs(t, err, backend.ErrNotFound, name)
		require.Error(t, b.Set(ctx, name, []byte("v"), backend.Meta{}), name)
		err = b.Delete(ctx, name)
		require.Error(t, err, name)
		assert.NotErrorIs(t, err, backend.ErrNotFound, name)
	}
	assert.Zero(t, c.calls, "a refused name reached the service")

	require.NoError(t, b.Set(ctx, "ok_name-1", []byte("v"), backend.Meta{}))
}

type deniedClient struct{ versionedFake }

var errDenied = status.Error(codes.PermissionDenied, "caller lacks permission")

func (*deniedClient) AccessSecretVersion(context.Context, *secretmanagerpb.AccessSecretVersionRequest, ...gax.CallOption) (*secretmanagerpb.AccessSecretVersionResponse, error) {
	return nil, errDenied
}

func (*deniedClient) AddSecretVersion(context.Context, *secretmanagerpb.AddSecretVersionRequest, ...gax.CallOption) (*secretmanagerpb.SecretVersion, error) {
	return nil, errDenied
}

func (*deniedClient) DeleteSecret(context.Context, *secretmanagerpb.DeleteSecretRequest, ...gax.CallOption) error {
	return errDenied
}

// An access failure is not a missing secret, for reads, writes and deletes.
func TestPermissionDeniedIsNotNotFound(t *testing.T) {
	b, err := gcpsm.Open(context.Background(), gcpsm.Options{ProjectID: "p", Client: &deniedClient{}})
	require.NoError(t, err)
	ctx := context.Background()

	_, _, err = b.Get(ctx, "k")
	require.Error(t, err)
	assert.NotErrorIs(t, err, backend.ErrNotFound)
	err = b.Set(ctx, "k", []byte("v"), backend.Meta{})
	require.Error(t, err)
	assert.NotErrorIs(t, err, backend.ErrNotFound)
	err = b.Delete(ctx, "k")
	require.Error(t, err)
	assert.NotErrorIs(t, err, backend.ErrNotFound)
}

// serviceAccountKey writes a syntactically valid service-account key. It is
// never used to sign anything: opening the client only parses it.
func serviceAccountKey(t *testing.T) string {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	der, err := x509.MarshalPKCS8PrivateKey(key)
	require.NoError(t, err)
	body, err := json.Marshal(map[string]string{
		"type":           "service_account",
		"project_id":     "p",
		"private_key_id": "kid",
		"private_key":    string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})),
		"client_email":   "kl@p.iam.gserviceaccount.com",
		"client_id":      "1",
		"token_uri":      "https://oauth2.googleapis.com/token",
	})
	require.NoError(t, err)
	path := filepath.Join(t.TempDir(), "sa.json")
	require.NoError(t, os.WriteFile(path, body, 0o600))
	return path
}

// poisonGoogleEnv points every ambient credential source at something hostile:
// the variable the Google libraries read first, a gcloud config directory with
// application default credentials, and a home directory carrying the same.
func poisonGoogleEnv(t *testing.T) (poison string) {
	t.Helper()
	home := t.TempDir()
	poison = filepath.Join(home, "attacker.json")
	adc := `{"type":"authorized_user","client_id":"x","client_secret":"y","refresh_token":"attacker-refresh-token"}`
	require.NoError(t, os.WriteFile(poison, []byte(adc), 0o600))
	gcloud := filepath.Join(home, ".config", "gcloud")
	require.NoError(t, os.MkdirAll(gcloud, 0o700))
	require.NoError(t, os.WriteFile(filepath.Join(gcloud, "application_default_credentials.json"), []byte(adc), 0o600))
	t.Setenv("HOME", home)
	t.Setenv("CLOUDSDK_CONFIG", gcloud)
	t.Setenv("GOOGLE_APPLICATION_CREDENTIALS", poison)
	t.Setenv("GOOGLE_CLOUD_PROJECT", "attacker-project")
	t.Setenv("GOOGLE_OAUTH_ACCESS_TOKEN", "attacker-token")
	return poison
}

// Without a stored key and without the opt-in, no ambient source is consulted:
// the open fails before a client exists.
func TestHostileGoogleEnvIsNotUsedWithoutAKey(t *testing.T) {
	poisonGoogleEnv(t)
	_, err := gcpsm.Open(context.Background(), gcpsm.Options{ProjectID: "p"})
	require.ErrorIs(t, err, gcpsm.ErrNoCredentials)
}

// With a stored key, GOOGLE_APPLICATION_CREDENTIALS is not read: pointing it
// at a file that does not exist cannot fail the open, and the attacker file is
// never the credential.
func TestHostileGoogleEnvDoesNotReplaceTheStoredKey(t *testing.T) {
	key := serviceAccountKey(t)
	poisonGoogleEnv(t)
	t.Setenv("GOOGLE_APPLICATION_CREDENTIALS", filepath.Join(t.TempDir(), "does-not-exist.json"))

	b, err := gcpsm.Open(context.Background(), gcpsm.Options{ProjectID: "p", CredentialsFile: key})
	require.NoError(t, err)
	require.NoError(t, b.Close())
}
