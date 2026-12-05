//go:build live

package live

import (
	"net/url"
	"os"
	"regexp"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keylatch/keylatch/internal/config"
)

// The tests below run a GCP and an Azure connection through the placeholder
// runtime against real accounts. No release claim rests on them yet: the
// templates are not in release-checks/live-proven.json and not in proofs, so
// they use optional instead of need. There is no OAuth test: an oauth-refresh
// connection stores two secrets, and `keylatch connection add` reads only one
// from stdin.

// optional returns the values of the named variables, and skips the test when
// one is unset. Unlike need it skips under REQUIRED=1 as well: the scheduled
// run sets REQUIRED=1 to catch a missing secret of a proven provider, and a
// provider that is not proven must not fail it.
func optional(t *testing.T, names ...string) map[string]string {
	t.Helper()
	vals := map[string]string{}
	for _, n := range names {
		v := os.Getenv(n)
		if v == "" {
			t.Skipf("%s not set", n)
		}
		vals[n] = v
	}
	return vals
}

// mintedClient is the program a minted run starts. It finds its credential the
// way the provider's tools do (the GCE metadata server or the App Service
// identity endpoint), prints it, and calls one API with it as a Bearer token. What it prints is what the run's command sees.
const mintedClient = `
import json, os, sys, urllib.parse, urllib.request
mode, url = sys.argv[1], sys.argv[2]

def get(target, headers):
    req = urllib.request.Request(target, headers=dict({"user-agent": "keylatch-live"}, **headers))
    with urllib.request.urlopen(req, timeout=60) as res:
        return res.status, res.read(4000).decode("utf-8", "replace")

if mode == "gcp":
    _, body = get("http://%s/computeMetadata/v1/instance/service-accounts/default/token" % os.environ["GCE_METADATA_HOST"], {"Metadata-Flavor": "Google"})
    token = json.loads(body)["access_token"]
elif mode == "azure":
    query = "resource=%s&api-version=2019-08-01" % urllib.parse.quote(sys.argv[3], safe="")
    _, body = get(os.environ["IDENTITY_ENDPOINT"] + "?" + query, {"X-IDENTITY-HEADER": os.environ["IDENTITY_HEADER"]})
    token = json.loads(body)["access_token"]
else:
    sys.exit("unknown mode " + mode)
print("token=" + token)
status, body = get(url, {"Authorization": "Bearer " + token})
print("status=%d" % status)
print(body)
`

var tokenLine = regexp.MustCompile(`(?m)^token=(\S+)$`)

// mintedRun runs the client through the placeholder runtime and returns its
// output and the token it printed. The token must be a placeholder.
func mintedRun(t *testing.T, r *rig, connection, mode, url string, extra ...string) (out, token string) {
	t.Helper()
	r.startDaemon()
	client := r.writeFile("minted-client.py", mintedClient)
	out = r.run(connection, "placeholder", nil, append([]string{"python3", client, mode, url}, extra...)...)
	m := tokenLine.FindStringSubmatch(out)
	require.NotNil(t, m, "the client printed no token:\n%s", out)
	token = m[1]
	assert.Contains(t, token, "klph_", "the command holds a placeholder, not the minted token")
	assert.Contains(t, out, "status=200")
	return out, token
}

// TestGCPMinted runs a client that reads its token from the metadata server
// the run serves. The daemon impersonates the target service account when the
// client's first request to Google needs the token, limited to one scope.
func TestGCPMinted(t *testing.T) {
	v := optional(t, "LIVE_GCP_SERVICE_ACCOUNT_KEY", "LIVE_GCP_TARGET_SERVICE_ACCOUNT", "LIVE_GCP_PROJECT")
	r := newRig(t, func(c *config.Config) {
		c.Connections = map[string]config.ConnectionPolicy{
			"gcp": {Mint: &config.MintPolicy{GCP: &config.GCPMintPolicy{
				Callers:        []string{"human", "service", "host"},
				ServiceAccount: v["LIVE_GCP_TARGET_SERVICE_ACCOUNT"],
				Scopes:         []string{"https://www.googleapis.com/auth/devstorage.read_only"},
				MaxTTL:         600,
			}}},
		}
	})
	r.connect("gcp", "service_account_key", v["LIVE_GCP_SERVICE_ACCOUNT_KEY"])

	out, token := mintedRun(t, r, "gcp", "gcp", "https://storage.googleapis.com/storage/v1/b?project="+url.QueryEscape(v["LIVE_GCP_PROJECT"]))
	assert.True(t, strings.HasPrefix(token, "ya29.klph_"), "the placeholder looks like a Google token: %q", token)
	assert.Contains(t, out, `"kind"`)
	assert.NotContains(t, out, "BEGIN PRIVATE KEY")
	for _, m := range regexp.MustCompile(`ya29\.[A-Za-z0-9._-]+`).FindAllString(out, -1) {
		assert.True(t, strings.HasPrefix(m, "ya29.klph_"), "a Google access token other than the placeholder reached the command")
	}
}

// TestAzureMinted runs a client that reads its token from the identity
// endpoint the run serves. The daemon asks Entra ID for a token for Azure
// Resource Manager when the client's first request needs it. Listing
// subscriptions answers 200 for any identity, with or without a role.
func TestAzureMinted(t *testing.T) {
	v := optional(t, "LIVE_AZURE_TENANT_ID", "LIVE_AZURE_CLIENT_ID", "LIVE_AZURE_CLIENT_SECRET")
	const resource = "https://management.azure.com/"
	r := newRig(t, func(c *config.Config) {
		c.Connections = map[string]config.ConnectionPolicy{
			"azure": {Mint: &config.MintPolicy{Azure: &config.AzureMintPolicy{
				Callers:  []string{"human", "service", "host"},
				Resource: resource,
				// Entra ID picks the lifetime of a token, usually an hour; a longer
				// one than the policy allows is refused.
				MaxTTL: 5400,
			}}},
		}
	})
	r.connect("azure", "client_secret", v["LIVE_AZURE_CLIENT_SECRET"],
		"-f", "tenant_id="+v["LIVE_AZURE_TENANT_ID"], "-f", "client_id="+v["LIVE_AZURE_CLIENT_ID"])

	out, token := mintedRun(t, r, "azure", "azure", "https://management.azure.com/subscriptions?api-version=2022-12-01", resource)
	assert.False(t, strings.HasPrefix(token, "eyJ"), "the command holds an opaque placeholder, not the token JWT")
	assert.Contains(t, out, `"value"`)
}
