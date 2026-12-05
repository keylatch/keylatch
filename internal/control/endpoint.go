package control

import (
	"context"
	"fmt"
	"os"
	"path/filepath"

	"github.com/keylatch/keylatch/internal/cloudcreds"
	"github.com/keylatch/keylatch/internal/runner"
)

// startCredentialEndpoint serves the session's credential endpoint on a
// loopback port for the life of the child and returns the environment that
// points the child's SDKs at it. The endpoint hands out the placeholder, never
// a real value. The child's cloud CLI configuration directory is an empty
// directory of the run, so a credential the user's own login left behind is not
// found beside the placeholder. cleanup stops the endpoint and removes the
// run's directory.
func startCredentialEndpoint(ctx context.Context, ep *CredentialEndpoint) (env []runner.EnvAssign, cleanup func(), err error) {
	switch ep.Protocol {
	case EndpointGCEMetadata:
		return startGCEMetadata(ctx, ep)
	case EndpointAppServiceIdentity:
		srv, err := cloudcreds.Start(ctx, cloudcreds.Config{Provider: "azure", Token: ep.Token, Resource: ep.Resource})
		if err != nil {
			return nil, nil, fmt.Errorf("start the credential endpoint: %w", err)
		}
		dir, cleanup, err := runDir(srv.Close, "azure-config")
		if err != nil {
			return nil, nil, err
		}
		return []runner.EnvAssign{
			{Name: "IDENTITY_ENDPOINT", Value: srv.IdentityEndpoint()},
			{Name: "IDENTITY_HEADER", Value: srv.IdentityHeader()},
			{Name: "AZURE_CONFIG_DIR", Value: dir},
		}, cleanup, nil
	}
	return nil, nil, fmt.Errorf("the daemon asked for a credential endpoint of type %q, which this keylatch does not serve; update keylatch", ep.Protocol)
}

// runDir creates a temporary directory holding an empty subdirectory named
// sub, and returns the subdirectory. The cleanup it returns runs stop and then
// removes the whole directory; when creating it fails, stop runs at once.
func runDir(stop func(), sub string) (string, func(), error) {
	root, err := os.MkdirTemp("", "keylatch-run-")
	if err != nil {
		stop()
		return "", nil, fmt.Errorf("create run directory: %w", err)
	}
	cleanup := func() {
		stop()
		_ = os.RemoveAll(root)
	}
	dir := filepath.Join(root, sub)
	if err := os.Mkdir(dir, 0o700); err != nil {
		cleanup()
		return "", nil, fmt.Errorf("create run directory: %w", err)
	}
	return dir, cleanup, nil
}

func startGCEMetadata(ctx context.Context, ep *CredentialEndpoint) ([]runner.EnvAssign, func(), error) {
	srv, err := cloudcreds.Start(ctx, cloudcreds.Config{Provider: "gcp", Token: ep.Token, Account: ep.Account, Scopes: ep.Scopes})
	if err != nil {
		return nil, nil, fmt.Errorf("start the credential endpoint: %w", err)
	}
	config, cleanup, err := runDir(srv.Close, "gcloud-config")
	if err != nil {
		return nil, nil, err
	}
	file := filepath.Join(filepath.Dir(config), "access-token")
	if err := os.WriteFile(file, []byte(ep.Token), 0o600); err != nil {
		cleanup()
		return nil, nil, fmt.Errorf("write token file: %w", err)
	}
	return []runner.EnvAssign{
		{Name: "GCE_METADATA_HOST", Value: srv.MetadataHost()},
		{Name: "GCE_METADATA_IP", Value: srv.Addr()},
		{Name: "CLOUDSDK_AUTH_ACCESS_TOKEN_FILE", Value: file},
		{Name: "CLOUDSDK_CONFIG", Value: config},
	}, cleanup, nil
}
