package registry_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"

	"github.com/keylatch/keylatch/internal/registry"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestFSLoader_MissingDir(t *testing.T) {
	loader := &registry.FSLoader{
		Dir:  "/nonexistent/path/that/does/not/exist",
		Tier: registry.TierLocal,
	}
	result, err := loader.LoadAll(context.Background())
	require.NoError(t, err, "missing directory should not return an error")
	assert.Nil(t, result, "missing directory should return nil slice")
}

func TestFSLoader_ValidTemplate(t *testing.T) {
	dir := t.TempDir()
	err := os.WriteFile(filepath.Join(dir, "test.yaml"), []byte(validMinimalTemplate), 0o600)
	require.NoError(t, err)

	loader := &registry.FSLoader{Dir: dir, Tier: registry.TierLocal}
	loaded, err := loader.LoadAll(context.Background())
	require.NoError(t, err)
	require.Len(t, loaded, 1)
	assert.Equal(t, "test-provider", loaded[0].Template.Provider)
	assert.Equal(t, registry.SourceLocal, loaded[0].Source)
}

func TestFSLoader_SchemaInvalid(t *testing.T) {
	dir := t.TempDir()
	err := os.WriteFile(filepath.Join(dir, "bad.yaml"), []byte(schemaInvalidTemplate), 0o600)
	require.NoError(t, err)

	loader := &registry.FSLoader{Dir: dir, Tier: registry.TierLocal}
	_, err = loader.LoadAll(context.Background())
	require.Error(t, err, "schema-invalid template must return an error")
}

func TestFSLoader_RequireSig_NoSigFile(t *testing.T) {
	dir := t.TempDir()
	err := os.WriteFile(filepath.Join(dir, "test.yaml"), []byte(validMinimalTemplate), 0o600)
	require.NoError(t, err)

	loader := &registry.FSLoader{Dir: dir, Tier: registry.TierCommunity, RequireSig: true}
	loaded, err := loader.LoadAll(context.Background())
	require.NoError(t, err, "missing .sig file should not return an error (template skipped)")
	assert.Empty(t, loaded, "template without .sig should be skipped")
}

func signedCommunityDir(t *testing.T) (dir string, keyPEM []byte) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	der, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	require.NoError(t, err)
	keyPEM = pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})

	dir = t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "test.yaml"), []byte(validMinimalTemplate), 0o600))
	digest := sha256.Sum256([]byte(validMinimalTemplate))
	sig, err := ecdsa.SignASN1(rand.Reader, priv, digest[:])
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(filepath.Join(dir, "test.yaml.sig"), []byte(base64.StdEncoding.EncodeToString(sig)), 0o600))
	return dir, keyPEM
}

func TestFSLoader_RequireSig_ValidSignature(t *testing.T) {
	dir, key := signedCommunityDir(t)

	loader := &registry.FSLoader{Dir: dir, Tier: registry.TierCommunity, RequireSig: true, TrustedKey: key}
	loaded, err := loader.LoadAll(context.Background())
	require.NoError(t, err)
	require.Len(t, loaded, 1, "template signed by the trusted key should be loaded")
	assert.Equal(t, registry.SourceCommunity, loaded[0].Source)
}

func TestFSLoader_RequireSig_UntrustedKeyAndTamperedTemplate(t *testing.T) {
	dir, _ := signedCommunityDir(t)
	other, otherKey := signedCommunityDir(t)

	loaded, err := (&registry.FSLoader{Dir: dir, Tier: registry.TierCommunity, RequireSig: true, TrustedKey: otherKey}).LoadAll(context.Background())
	require.NoError(t, err)
	assert.Empty(t, loaded, "signature from another key must be rejected")

	require.NoError(t, os.WriteFile(filepath.Join(other, "test.yaml"), []byte(validMinimalTemplate+"\n# tampered\n"), 0o600))
	loaded, err = (&registry.FSLoader{Dir: other, Tier: registry.TierCommunity, RequireSig: true, TrustedKey: otherKey}).LoadAll(context.Background())
	require.NoError(t, err)
	assert.Empty(t, loaded, "template changed after signing must be rejected")
}
