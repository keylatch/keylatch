# Runtime Modes

Keylatch has five runtime modes, which decide how a credential reaches a subprocess. The provider
template picks the mode and `--runtime <mode>` on `keylatch run` overrides it. A name that is not a
mode fails with `unknown runtime mode`.

## The modes

| Mode | Status | Description |
|------|--------|-------------|
| `gateway` | Supported | The default for API-key HTTP services. The child gets a session token and `KEYLATCH_GATEWAY_URL`; for OpenAI, Anthropic, OpenRouter and custom connections it also gets the SDK base URL and the one key variable that holds the connection's auth secret (the key is the session token), so an unmodified SDK works. No other provider gets a key variable set to the token, because CLIs such as `gh` and `git` read `GITHUB_TOKEN` and would send it to the real host; those children use `KEYLATCH_GATEWAY_URL` and `KEYLATCH_GATEWAY_TOKEN`, and the placeholder runtime serves git and `gh`. Requires `keylatch gateway up`. |
| `placeholder` | Supported | The child gets a worthless placeholder and `HTTPS_PROXY`; the daemon's session proxy swaps in the real value only toward the hosts the template binds; see [placeholder-substitution.md](placeholder-substitution.md). Chosen automatically when the template declares host-bound slots and a daemon or the broker serves it. The listener `keylatch gateway up --proxy-listen` is the network form of this mode; see [proxy.md](proxy.md). |
| `adapter` | Supported | The child talks to a protocol adapter or credential helper (Postgres, MySQL, Redis, git credential, ssh-agent, docker credential) and the daemon authenticates upstream; see [protocol-adapters.md](protocol-adapters.md). |
| `minted` | Unavailable | Not served on its own. Minted credentials (GitHub App, Google Cloud, Azure, OAuth refresh) are delivered through placeholder sessions: `keylatchd` mints and renews the token and the command holds a placeholder. `--runtime minted` serves no connection. See [Minted credentials through placeholders](#minted-credentials-through-placeholders). |
| `contained` | Supported | The daemon runs the command in a Keylatch sandbox that holds placeholders, and its egress side substitutes the real value toward the bound hosts; see [contained-runtime.md](contained-runtime.md). A last resort, only with `--runtime contained`, under policy and approval; it is never selected automatically. |

`gateway` is portable and supported on Linux, macOS and Windows. `placeholder` and
`contained` are supported on all three, each proven by an escape suite on that host: Linux
(namespaces, Landlock, seccomp), macOS (Seatbelt) and Windows (AppContainer and a job object). On
macOS and Windows the `placeholder` runtime does not put the child in a sandbox: the child can reach
the network directly, but holds only placeholders. See the limits in
[the macOS and Windows broker guide](guides/broker-macos-windows.md#limits-of-this-release).

### How the mode is picked

One selector picks the mode when `--runtime` names none, for `keylatch run` and for keylatchd alike:
`placeholder` when the template prefers it or declares host-bound slots and the process serves
placeholders; `adapter` when the template binds a protocol
adapter and no slots and the process serves adapters; `gateway` otherwise. A template that lists no
preference falls back to `gateway`. A template whose credential is minted prefers `placeholder`, so
it is served by the daemon. A template whose `unavailable` field is set (Dropbox and Google
Workspace declare no actions or slots, so no runtime can serve them; AWS and HashiCorp Vault
cannot be served on placeholders) is refused with its reason.

### Placeholder listener for GitHub

`keylatch gateway up --proxy-listen` (or `connections.<name>.proxy.github[]` in the config) serves
git and `gh` through an intercepting CONNECT proxy that injects a minted GitHub App installation
token. It is the network form of the `placeholder` mode for a machine that reaches a remote
gateway, supported on Linux, macOS and Windows, and listed in `keylatch doctor` under `placeholder`.
See [proxy.md](proxy.md).

The support manifest is the single source for which modes are enabled. `keylatch doctor` prints it.

## Minted credentials through placeholders

Some providers hand out short-lived tokens that Keylatch asks for on your behalf: GitHub App
installation tokens, Google Cloud service-account tokens, Azure access tokens and OAuth access
tokens. These are served through placeholder sessions. `keylatchd` mints the token, renews it and
keeps it in its own memory. The command holds a placeholder, and the session proxy swaps in the
real token only on requests to the hosts the connection is bound to. The command never holds the
real token.

Start `keylatchd serve`, then run the command. With a daemon running, the mode is picked for you;
`--runtime placeholder` is the explicit form.

```bash
keylatch run --repo owner/name github-app -- gh api repos/owner/name
```

`--repo` and `--permission` are read by the command line when it hands the run to `keylatchd`;
without a running daemon they are rejected as unknown flags. Without `--repo` the policy's only
allowed repository is used, and a policy that allows several needs `--repo`.

`--runtime minted` serves no connection: `keylatchd` refuses it, and so does the command line. Leave
`--runtime` out, or name `placeholder`.

The connection's `mint` policy lists the caller kinds that may run. For Google Cloud, Azure and
OAuth refresh that list is `callers` (service and host when it is empty); an agent session is always
refused, and a policy that lists `agent` is invalid. For GitHub App it is `placeholder_callers`,
which must name every caller kind that may run, people at a terminal (`human`) included, and may
include `agent`; when it is empty every run is refused.

A run's session lasts as long as the run. `keylatch run` renews it about every 100 seconds while the
command runs. If `keylatch run` dies, the daemon ends the session within five minutes of the last
renewal. A session never lasts longer than seven days, or than the TTL the connection's policy
sets for the run, whichever is shorter. When the policy asks for approval, the prompt names the hosts
the token is sent to, including the `api_hosts` of the mint policy.

Only `keylatch run` can renew its session. The renewal needs a secret that stays with `keylatch run`
and is never put in the command's environment, so a command that outlives `keylatch run` cannot
keep its own session alive. Each renewal also starts the session's request budget again, so a long
run is not cut off after a fixed number of requests.

Renewing does not re-check the policy. For Google Cloud, Azure and OAuth refresh the daemon reads
the policy again before each token it mints, so a narrowed or removed policy stops the next token.
A GitHub App session is checked against the policy when it opens; a policy change applies to the
next run.

### What the command gets

| Provider | The command gets | Token goes to |
|---|---|---|
| GitHub App (`github-app`) | `GH_TOKEN` and `GITHUB_TOKEN` set to placeholders | `api.github.com`, `uploads.github.com` and, for git over HTTPS, `github.com` |
| Google Cloud (`gcp`) | `GOOGLE_OAUTH_ACCESS_TOKEN`, `GCE_METADATA_HOST`, `GCE_METADATA_IP` and `CLOUDSDK_AUTH_ACCESS_TOKEN_FILE` | `*.googleapis.com` |
| Azure (`azure`) | `IDENTITY_ENDPOINT` and `IDENTITY_HEADER` | The hosts of the resource the policy names, or `api_hosts` |
| OAuth refresh (`oauth-refresh`) | `OAUTH_ACCESS_TOKEN` | The hosts in `api_hosts` |

For Google Cloud and Azure, `keylatch run` also starts a loopback endpoint for the length of the
run. It answers the SDK's token request with the placeholder, never the real token. For Google
Cloud it writes the placeholder to a private file that `CLOUDSDK_AUTH_ACCESS_TOKEN_FILE` names, and
it sets `CLOUDSDK_CONFIG` to an empty directory of the run, so `gcloud` and Google application
default credentials do not pick up your own `~/.config/gcloud` login. For Azure it sets
`AZURE_CONFIG_DIR` to an empty directory of the run for the same reason. The directories are removed
when the run ends. The environment variables that would point an SDK at other credentials, such as
`GOOGLE_APPLICATION_CREDENTIALS`, `AZURE_CLIENT_ID`, `AZURE_CLIENT_SECRET` or
`AZURE_FEDERATED_TOKEN_FILE`, are removed from the command's environment; on Windows the names are
matched without regard to case.

Which SDKs and tools pick these variables up is only partly proven. The tests prove that Keylatch
sets them, that the loopback endpoint answers the metadata and managed-identity requests with the
placeholder, and that the real token is never in the command. They do not prove how each SDK
version discovers credentials. A live run against a real Google Cloud account and a real Azure
account is outstanding, so treat both as unverified until you have tried your own tools.

### Policy

Each connection's `mint` policy in the operator's `config.json` sets the scope.

- `github-app`: `mint.github_app` sets the repositories, the permissions and `placeholder_callers`;
  see [placeholder-substitution.md](placeholder-substitution.md#github-app-tokens).
- `gcp`: `mint.gcp` names the `service_account` to impersonate, the OAuth `scopes` a token may
  carry and `max_ttl` (1 to 3600 seconds, default 3600). The connection holds
  `service_account_key`, the key of an identity that has only the Service Account Token Creator
  role on the target.
- `azure`: `mint.azure` names the `resource` and `max_ttl` (1 to 5400 seconds, default 3600). The
  connection holds `tenant_id`, `client_id` and `client_secret`. For workload identity federation,
  set `mint.azure.authentication` to `federated` and store `client_assertion` in the connection, a
  short-lived JWT from the external identity provider registered in Entra ID. A missing or refused
  assertion fails; it does not fall back to a client secret. `api_hosts` is optional: without it
  the hosts follow from the resource when it is `https://management.azure.com/`,
  `https://management.core.windows.net`, `https://graph.microsoft.com`, `https://vault.azure.net`
  or `https://storage.azure.com/`. Any other resource needs `api_hosts`. `https://database.windows.net/` is refused, because SQL does not
  use HTTP.
- `oauth-refresh`: `mint.oauth` names the provider's `token_endpoint` (https, or http on a loopback
  address), the `scopes` a token
  may carry, `max_ttl` (1 to 5400 seconds, default 3600) and `api_hosts`. `api_hosts` is required:
  it lists the hosts the token may be sent to, and without it the run is refused. The connection
  holds `client_id`, `client_secret` and `refresh_token`.

```json
{
  "connections": {
    "gcp": {
      "mint": {
        "gcp": {
          "service_account": "reader@my-project.iam.gserviceaccount.com",
          "scopes": ["https://www.googleapis.com/auth/cloud-platform.read-only"],
          "max_ttl": 3600
        }
      }
    }
  }
}
```

The daemon mints the token the first time a request needs it and mints a fresh one shortly before
it expires. It checks what each provider returns: Google's token is introspected for scopes and
expiry, an Azure reply must match the requested resource and a lifetime within `max_ttl`, and an
OAuth reply must report the requested scopes and a lifetime within `max_ttl`. A reply that does not
match fails closed. A request that finds no token gets a `credential_unavailable` answer; a token
the provider refused or returned wrongly is also written as a `mint` audit event with an error
outcome.

The GitHub App token in use is revoked when the run ends; a token replaced by a fresh one during a
long run is wiped and expires on its own within the hour. Google Cloud, Azure and OAuth tokens
cannot be revoked by Keylatch. Keylatch wipes them when the run ends and they expire on their own,
so keep `max_ttl` short.

### Limits

- For Google Cloud, Azure and OAuth refresh only the `Authorization: Bearer` header is substituted;
  for GitHub App also `Authorization: token` toward the API and the password of git's Basic
  authentication toward `github.com`. A token in a URL, a query string or a request body counts as
  misuse and suspends the session.
- The token goes only to the bound hosts. A request to any other host is refused.
- Signed URLs do not work. `gsutil signurl` and similar calls need a private key, which the command
  does not hold.
- Tools that decode the token themselves fail on a placeholder. The `az` command-line tool is not
  supported. Azure Terraform providers that use managed identity are untested.
- Credentials already in your home directory, such as `~/.config/gcloud`, may win over the
  placeholder in an SDK's default credential chain. The command's home directory is not isolated.
- On macOS and Windows the command can reach the network directly, but it holds only
  placeholders.

### AWS and HashiCorp Vault

Both are listed and neither is available. Through `keylatchd` a run is refused with the reason;
without a running daemon, `keylatch run` stops because the placeholder mode needs `keylatchd`.

- **AWS** (`aws`): AWS signs every request with the secret key inside the command. A placeholder
  cannot be swapped into a signature, and Keylatch cannot keep the key out of the command.
- **HashiCorp Vault** (`hashicorp-vault`): Vault dynamic secrets are database or AWS credentials
  that the command uses itself, over protocols Keylatch cannot swap values in.

### Audit

Every mint writes one `mint` audit event with `runtime` `placeholder` and no token; a policy refusal
and the end of a session write further `mint` events. The session
writes `proxy_session` events when it opens and closes, and a `proxy_substituted` event the first
time a token is swapped in for a host. Without a writable audit log nothing is minted.

## Remote MCP servers

`keylatch mcp proxy <connection> --url <remote MCP URL>` is an MCP stdio server that forwards to
a remote Streamable HTTP MCP server and adds the connection's token as the header its slot names,
so the agent's MCP configuration holds a connection name and a URL and no token:

```json
{"mcpServers": {"remote": {"command": "keylatch", "args": ["mcp", "proxy", "remote-mcp", "--url", "https://mcp.example.com/mcp"]}}}
```

The URL must be https on a host the connection's header slot is bound to; redirects are not
followed. The connection's policy is checked before the first request, every request is audited
as a `call` event named `mcp.<method>`, and an answer that repeats the token is redacted.

## The gateway invariant

In gateway mode the child process receives a short-lived Keylatch session token and a
gateway URL, never the provider key. The gateway sends the provider key only to the allowlisted
provider.

## Agent sessions

When Keylatch detects an agent session (`CLAUDECODE=1`, `CODEX_SANDBOX` set, a harness ancestor, a
session ticket), the `gateway`, `placeholder` and `adapter` modes stay available. No command prints a raw credential value.
Detection is a label, not a security boundary; see
[Security](security.md).

## Credential storage path

Credentials are stored at the four-segment path:

```text
<namespace>/<category>/<provider>/<field>
```

For example `default/ai/openrouter/api_key`. The path format is the same for every backend, CLI
command and gateway vault lookup.

## Gateway token constraints

The token `keylatch gateway token create` prints is a constrained bearer token:

- **TTL**: it expires after the declared `--ttl` (default `1h`); an expired token returns `401 token_expired`.
- **Scope**: each token names the capabilities it may use, such as `openrouter.chat.completion`; a route outside that scope returns `403 capability_mismatch`.
- **Audience**: the capability format `<provider>.<action>` ties a token to one provider; a token for `openrouter` cannot be used on `sentry` routes.
- **Replay protection**: a token created with `--max-uses N` is accepted at most N times; the next request returns `401 token_exhausted`.
- **Revocation**: `keylatch gateway token revoke` ends a token; a revoked token returns `401 token_revoked`.

## SDK route resolution

For providers whose template sets `runtime_support.sdk_routes: true` or declares a gateway action with an explicit `sdk_path`, the gateway
registers the route at `/sdk/<provider>` followed by that path, so an SDK whose base URL is
`/sdk/<provider>` reaches it with its own request paths. Without an `sdk_path` it synthesizes
`/sdk/<provider>/v1/<action>`. The synthesized path is not registered when an explicit one exists.

```
sdk_path: /v1/chat/completions  ->  POST /sdk/openai/v1/chat/completions
sdk_path: /v1/models            ->  GET  /sdk/openai/v1/models
sdk_path: /api/v1/models        ->  GET  /sdk/openrouter/api/v1/models
```

## Diagnosing mode availability

```bash
keylatch policy explain openrouter
keylatch policy explain openrouter --json
```

The report says, for each mode, whether the provider supports it and whether it is available given
the current state (for example, whether the gateway is running).
