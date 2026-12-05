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
// a real value. cleanup stops the endpoint and removes the token file.
func startCredentialEndpoint(ctx context.Context, ep *CredentialEndpoint) (env []runner.EnvAssign, cleanup func(), err error) {
	switch ep.Protocol {
	case EndpointGCEMetadata:
		return startGCEMetadata(ctx, ep)
	case EndpointAppServiceIdentity:
		srv, err := cloudcreds.Start(ctx, cloudcreds.Config{Provider: "azure", Token: ep.Token, Resource: ep.Resource})
		if err != nil {
			return nil, nil, fmt.Errorf("start the credential endpoint: %w", err)
		}
		return []runner.EnvAssign{
			{Name: "IDENTITY_ENDPOINT", Value: srv.IdentityEndpoint()},
			{Name: "IDENTITY_HEADER", Value: srv.IdentityHeader()},
		}, srv.Close, nil
	}
	return nil, nil, fmt.Errorf("the daemon asked for a credential endpoint of type %q, which this keylatch does not serve; update keylatch", ep.Protocol)
}

func startGCEMetadata(ctx context.Context, ep *CredentialEndpoint) ([]runner.EnvAssign, func(), error) {
	srv, err := cloudcreds.Start(ctx, cloudcreds.Config{Provider: "gcp", Token: ep.Token, Account: ep.Account, Scopes: ep.Scopes})
	if err != nil {
		return nil, nil, fmt.Errorf("start the credential endpoint: %w", err)
	}
	dir, err := os.MkdirTemp("", "keylatch-token-")
	if err != nil {
		srv.Close()
		return nil, nil, fmt.Errorf("create token file directory: %w", err)
	}
	cleanup := func() {
		srv.Close()
		_ = os.RemoveAll(dir)
	}
	file := filepath.Join(dir, "access-token")
	if err := os.WriteFile(file, []byte(ep.Token), 0o600); err != nil {
		cleanup()
		return nil, nil, fmt.Errorf("write token file: %w", err)
	}
	return []runner.EnvAssign{
		{Name: "GCE_METADATA_HOST", Value: srv.MetadataHost()},
		{Name: "GCE_METADATA_IP", Value: srv.Addr()},
		{Name: "CLOUDSDK_AUTH_ACCESS_TOKEN_FILE", Value: file},
	}, cleanup, nil
}
