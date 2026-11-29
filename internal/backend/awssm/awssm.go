// Package awssm implements the Backend interface using AWS Secrets Manager.
//
// Security invariants:
//   - Never log plaintext secret values; use HMAC of path for audit.
package awssm

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"unicode/utf8"

	"github.com/aws/aws-sdk-go-v2/aws"
	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/secretsmanager"
	"github.com/aws/aws-sdk-go-v2/service/secretsmanager/types"

	"github.com/keylatch/keylatch/internal/backend"
	vmeta "github.com/keylatch/keylatch/internal/vault/meta"
)

// compile-time interface check.
var _ backend.Backend = (*AWSSecretsManagerBackend)(nil)

// Options configures an AWSSecretsManagerBackend.
type Options struct {
	Region      string
	AccessKey   string
	SecretKey   string
	ForceDelete bool
	// Endpoint overrides the Secrets Manager endpoint (LocalStack, a VPC
	// endpoint). It must be https unless it is a loopback host. Without it
	// the regional AWS endpoint is used, whatever AWS_ENDPOINT_URL says.
	Endpoint string
	// Ambient lets the SDK's default credential chain supply credentials
	// (instance role, web identity, SSO, a profile) when no static key pair
	// is set. Without it and without a key pair Open refuses.
	Ambient bool

	// SMClient allows injecting a mock client for tests.
	SMClient SecretsManagerClient
}

// SecretsManagerClient is the interface satisfied by the AWS SDK client and by test mocks.
type SecretsManagerClient interface {
	GetSecretValue(ctx context.Context, params *secretsmanager.GetSecretValueInput, optFns ...func(*secretsmanager.Options)) (*secretsmanager.GetSecretValueOutput, error)
	ListSecrets(ctx context.Context, params *secretsmanager.ListSecretsInput, optFns ...func(*secretsmanager.Options)) (*secretsmanager.ListSecretsOutput, error)
	CreateSecret(ctx context.Context, params *secretsmanager.CreateSecretInput, optFns ...func(*secretsmanager.Options)) (*secretsmanager.CreateSecretOutput, error)
	PutSecretValue(ctx context.Context, params *secretsmanager.PutSecretValueInput, optFns ...func(*secretsmanager.Options)) (*secretsmanager.PutSecretValueOutput, error)
	DeleteSecret(ctx context.Context, params *secretsmanager.DeleteSecretInput, optFns ...func(*secretsmanager.Options)) (*secretsmanager.DeleteSecretOutput, error)
	DescribeSecret(ctx context.Context, params *secretsmanager.DescribeSecretInput, optFns ...func(*secretsmanager.Options)) (*secretsmanager.DescribeSecretOutput, error)
}

// restorer is implemented by the SDK client; Set uses it to bring back a
// secret that Delete scheduled for deletion.
type restorer interface {
	RestoreSecret(ctx context.Context, params *secretsmanager.RestoreSecretInput, optFns ...func(*secretsmanager.Options)) (*secretsmanager.RestoreSecretOutput, error)
}

// ErrNoCredentials means neither a static key pair nor ambient credentials
// were configured.
var ErrNoCredentials = errors.New("aws-sm backend: no credentials: store an access key pair with 'keylatch backend login aws-sm', or set backends.awssm.ambient_credentials to true to use the instance role, SSO or profile chain")

// AWSSecretsManagerBackend implements backend.Backend using AWS Secrets Manager.
type AWSSecretsManagerBackend struct {
	region string
	force  bool
	client SecretsManagerClient
}

// Open creates and configures an AWSSecretsManagerBackend.
// If opts.SMClient is set it is used directly (for tests). Otherwise the real
// AWS SDK client is constructed from the provided credentials or the default
// credential chain.
func Open(ctx context.Context, opts Options) (*AWSSecretsManagerBackend, error) {
	b := &AWSSecretsManagerBackend{
		region: opts.Region,
		force:  opts.ForceDelete,
		client: opts.SMClient,
	}
	if b.client != nil {
		return b, nil
	}

	if opts.Endpoint != "" {
		if err := backend.CheckEndpoint(opts.Endpoint); err != nil {
			return nil, fmt.Errorf("aws-sm backend: endpoint: %w", err)
		}
	}
	static := opts.AccessKey != "" && opts.SecretKey != ""
	if !static && !opts.Ambient {
		return nil, ErrNoCredentials
	}

	var cfg aws.Config
	if static {
		// A configured key pair is the only credential. The config is built
		// by hand so no profile, SSO cache, shared file or AWS_* variable
		// is read.
		if opts.Region == "" {
			return nil, errors.New("aws-sm backend: no region: set KEYLATCH_AWS_SM_REGION or AWS_REGION")
		}
		cfg = aws.Config{
			Region:      opts.Region,
			Credentials: aws.NewCredentialsCache(credentials.NewStaticCredentialsProvider(opts.AccessKey, opts.SecretKey, "")),
		}
	} else {
		var cfgOpts []func(*awsconfig.LoadOptions) error
		if opts.Region != "" {
			cfgOpts = append(cfgOpts, awsconfig.WithRegion(opts.Region))
		}
		loaded, err := awsconfig.LoadDefaultConfig(ctx, cfgOpts...)
		if err != nil {
			return nil, fmt.Errorf("aws-sm backend: load config: %w", err)
		}
		cfg = loaded
	}
	if cfg.Region == "" {
		return nil, errors.New("aws-sm backend: no region: set KEYLATCH_AWS_SM_REGION or AWS_REGION")
	}
	b.region = cfg.Region

	b.client = secretsmanager.NewFromConfig(cfg, func(o *secretsmanager.Options) {
		// AWS_ENDPOINT_URL[_SECRETS_MANAGER] and endpoint_url in a profile
		// would redirect signed requests and the values they carry; only
		// the configured endpoint counts.
		o.BaseEndpoint = nil
		if opts.Endpoint != "" {
			o.BaseEndpoint = aws.String(strings.TrimRight(opts.Endpoint, "/"))
		}
	})
	return b, nil
}

// validName enforces the Secrets Manager name alphabet so a bad path fails
// here with a clear message rather than as an API error.
func validName(path string) error {
	if path == "" || len(path) > 512 {
		return fmt.Errorf("invalid aws-sm secret name %q: 1-512 characters", path)
	}
	for _, r := range path {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
		case strings.ContainsRune("/_+=.@-", r):
		default:
			return fmt.Errorf("invalid aws-sm secret name %q: use letters, digits and /_+=.@-", path)
		}
	}
	return nil
}

// Name implements backend.Backend.
func (b *AWSSecretsManagerBackend) Name() string { return "aws-sm" }

// Capabilities implements backend.Backend.
func (b *AWSSecretsManagerBackend) Capabilities() []backend.Capability {
	return []backend.Capability{
		backend.CapList,
		backend.CapNetworkedFetch,
	}
}

// ID returns a stable unique identifier for this backend instance.
func (b *AWSSecretsManagerBackend) ID() string {
	return fmt.Sprintf("aws-sm:%s", b.region)
}

// Get retrieves a secret value from AWS Secrets Manager.
func (b *AWSSecretsManagerBackend) Get(ctx context.Context, path string) ([]byte, backend.Meta, error) {
	if err := validName(path); err != nil {
		return nil, backend.Meta{}, err
	}
	out, err := b.client.GetSecretValue(ctx, &secretsmanager.GetSecretValueInput{
		SecretId: aws.String(path),
	})
	if err != nil {
		if isAWSNotFound(err) || b.scheduledForDeletion(ctx, path, err) {
			return nil, backend.Meta{}, fmt.Errorf("%w: %s", backend.ErrNotFound, path)
		}
		return nil, backend.Meta{}, fmt.Errorf("aws-sm Get %q: %w", path, err)
	}

	var val []byte
	switch {
	case out.SecretString != nil:
		val = []byte(*out.SecretString)
	case out.SecretBinary != nil:
		val = out.SecretBinary
	default:
		return nil, backend.Meta{}, fmt.Errorf("%w: %s (no value)", backend.ErrNotFound, path)
	}

	m := backend.Meta{
		Path:    path,
		Backend: "aws-sm",
		Version: 1,
	}
	if out.ARN != nil {
		m.Accessor = backend.ID(*out.ARN)
	}
	return val, m, nil
}

// Set creates or updates a secret in AWS Secrets Manager. A value that is
// not valid UTF-8 is stored as SecretBinary so it reads back unchanged. A
// secret that Delete scheduled for deletion is restored first.
func (b *AWSSecretsManagerBackend) Set(ctx context.Context, path string, value []byte, _ backend.Meta) error {
	if err := validName(path); err != nil {
		return err
	}
	var str *string
	var bin []byte
	if utf8.Valid(value) {
		str = aws.String(string(value))
	} else {
		bin = value
	}
	desc, err := b.client.DescribeSecret(ctx, &secretsmanager.DescribeSecretInput{
		SecretId: aws.String(path),
	})
	if err != nil {
		if isAWSNotFound(err) {
			_, createErr := b.client.CreateSecret(ctx, &secretsmanager.CreateSecretInput{
				Name:         aws.String(path),
				SecretString: str,
				SecretBinary: bin,
			})
			if createErr != nil {
				return fmt.Errorf("aws-sm Set %q (create): %w", path, createErr)
			}
			return nil
		}
		return fmt.Errorf("aws-sm Set %q (describe): %w", path, err)
	}
	if desc != nil && desc.DeletedDate != nil {
		r, ok := b.client.(restorer)
		if !ok {
			return fmt.Errorf("aws-sm Set %q: secret is scheduled for deletion", path)
		}
		if _, err := r.RestoreSecret(ctx, &secretsmanager.RestoreSecretInput{SecretId: aws.String(path)}); err != nil {
			return fmt.Errorf("aws-sm Set %q (restore): %w", path, err)
		}
	}

	_, err = b.client.PutSecretValue(ctx, &secretsmanager.PutSecretValueInput{
		SecretId:     aws.String(path),
		SecretString: str,
		SecretBinary: bin,
	})
	if err != nil {
		return fmt.Errorf("aws-sm Set %q (put): %w", path, err)
	}
	return nil
}

// scheduledForDeletion reports whether a GetSecretValue failure is the
// InvalidRequestException AWS returns for a secret Delete scheduled for
// deletion. It asks DescribeSecret rather than reading the message.
func (b *AWSSecretsManagerBackend) scheduledForDeletion(ctx context.Context, path string, err error) bool {
	var ire *types.InvalidRequestException
	if !errors.As(err, &ire) {
		return false
	}
	desc, derr := b.client.DescribeSecret(ctx, &secretsmanager.DescribeSecretInput{SecretId: aws.String(path)})
	return derr == nil && desc != nil && desc.DeletedDate != nil
}

// Delete removes a secret from AWS Secrets Manager.
func (b *AWSSecretsManagerBackend) Delete(ctx context.Context, path string) error {
	if err := validName(path); err != nil {
		return err
	}
	_, err := b.client.DeleteSecret(ctx, &secretsmanager.DeleteSecretInput{
		SecretId:                   aws.String(path),
		ForceDeleteWithoutRecovery: aws.Bool(b.force),
	})
	if err != nil {
		if isAWSNotFound(err) {
			return fmt.Errorf("%w: %s", backend.ErrNotFound, path)
		}
		return fmt.Errorf("aws-sm Delete %q: %w", path, err)
	}
	return nil
}

// List returns metadata-only entries (names) from AWS Secrets Manager.
func (b *AWSSecretsManagerBackend) List(ctx context.Context, prefix string) ([]backend.Entry, error) {
	var entries []backend.Entry
	in := &secretsmanager.ListSecretsInput{}
	if prefix != "" {
		in.Filters = []types.Filter{{Key: types.FilterNameStringTypeName, Values: []string{prefix}}}
	}
	paginator := secretsmanager.NewListSecretsPaginator(b.client, in)
	for paginator.HasMorePages() {
		page, err := paginator.NextPage(ctx)
		if err != nil {
			return nil, fmt.Errorf("aws-sm List: %w", err)
		}
		for _, s := range page.SecretList {
			if s.Name == nil {
				continue
			}
			name := *s.Name
			if prefix != "" && !strings.HasPrefix(name, prefix) {
				continue
			}
			m := backend.Meta{
				Path:    name,
				Backend: "aws-sm",
				Version: 1,
			}
			if s.ARN != nil {
				m.Accessor = backend.ID(*s.ARN)
			}
			entries = append(entries, backend.Entry{Meta: m, Exists: true})
		}
	}
	return entries, nil
}

// GetMeta is not supported by this backend.
func (b *AWSSecretsManagerBackend) GetMeta(_ context.Context, _ string) (vmeta.Meta, error) {
	return vmeta.Meta{}, backend.ErrNotSupported
}

// SetMeta is not supported by this backend.
func (b *AWSSecretsManagerBackend) SetMeta(_ context.Context, _ string, _ vmeta.Meta) error {
	return backend.ErrNotSupported
}

// ListMeta is not supported by this backend.
func (b *AWSSecretsManagerBackend) ListMeta(_ context.Context, _ string) ([]vmeta.Meta, error) {
	return nil, backend.ErrNotSupported
}

// GetVersioned is not supported by this backend.
func (b *AWSSecretsManagerBackend) GetVersioned(_ context.Context, _ string, _ int) ([]byte, error) {
	return nil, backend.ErrNotSupported
}

// SetVersioned is not supported by this backend.
func (b *AWSSecretsManagerBackend) SetVersioned(_ context.Context, _ string, _ int, _ []byte) error {
	return backend.ErrNotSupported
}

// DeleteVersioned is not supported by this backend.
func (b *AWSSecretsManagerBackend) DeleteVersioned(_ context.Context, _ string, _ int) error {
	return backend.ErrNotSupported
}

// Close is a no-op for the aws-sm backend.
func (b *AWSSecretsManagerBackend) Close() error { return nil }

// isAWSNotFound returns true when an AWS error indicates the secret does not exist.
func isAWSNotFound(err error) bool {
	if err == nil {
		return false
	}
	var nfe *types.ResourceNotFoundException
	return errors.As(err, &nfe)
}
