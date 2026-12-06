---
title: Minted mode
description: Short-lived, scoped credentials for GitHub App, Google Cloud, Azure and OAuth refresh connections, delivered to the command as placeholders.
---

# Minted mode

Some providers hand out short-lived tokens that Keylatch asks for on your behalf: GitHub App installation tokens, Google Cloud service-account tokens, Azure access tokens and OAuth access tokens. `keylatchd` mints the token, renews it and keeps it in its own memory. The command holds a placeholder, and the session proxy swaps in the real token only on requests to the hosts the connection is bound to. The command never holds the real token.

Minted credentials are served through placeholder sessions, so you do not pass `--runtime minted`: `keylatchd` refuses it and so does the command line. Leave `--runtime` out, or name `placeholder`. `keylatch doctor` lists `minted` as unavailable on its own for the same reason.

Start `keylatchd serve`, then run the command:

```bash
keylatch run --repo owner/name github-app -- gh api repos/owner/name
```

`--repo` and `--permission` are read by the command line when it hands the run to `keylatchd`; without a running daemon they are rejected as unknown flags. Without `--repo` the policy's only allowed repository is used, and a policy that allows several needs `--repo`.

## Who may run

The connection's `mint` policy lists the caller kinds that may run. For Google Cloud, Azure and OAuth refresh that list is `callers` (service and host when it is empty); an agent session is always refused, and a policy that lists `agent` is invalid. For GitHub App it is `placeholder_callers`, which must name every caller kind that may run, people at a terminal (`human`) included, and may include `agent`; when it is empty every run is refused.

## Session lifetime

A run's session lasts as long as the run. `keylatch run` renews it about every 100 seconds while the command runs. If `keylatch run` dies, the daemon ends the session within five minutes of the last renewal. A session never lasts longer than seven days, or than the TTL the connection's policy sets for the run, whichever is shorter. When the policy asks for approval, the prompt names the hosts the token is sent to, including the `api_hosts` of the mint policy.

Only `keylatch run` can renew its session. The renewal needs a secret that stays with `keylatch run` and is never put in the command's environment, so a command that outlives `keylatch run` cannot keep its own session alive. Each renewal also starts the session's request budget again.

Renewing does not re-check the policy. For Google Cloud, Azure and OAuth refresh the daemon reads the policy again before each token it mints, so a narrowed or removed policy stops the next token. A GitHub App session is checked against the policy when it opens; a policy change applies to the next run.

## What the command gets

| Provider | The command gets | Token goes to |
|---|---|---|
| GitHub App (`github-app`) | `GH_TOKEN` and `GITHUB_TOKEN` set to placeholders | `api.github.com`, `uploads.github.com` and, for git over HTTPS, `github.com` |
| Google Cloud (`gcp`) | `GOOGLE_OAUTH_ACCESS_TOKEN`, `GCE_METADATA_HOST`, `GCE_METADATA_IP` and `CLOUDSDK_AUTH_ACCESS_TOKEN_FILE` | `*.googleapis.com` |
| Azure (`azure`) | `IDENTITY_ENDPOINT` and `IDENTITY_HEADER` | The hosts of the resource the policy names, or `api_hosts` |
| OAuth refresh (`oauth-refresh`) | `OAUTH_ACCESS_TOKEN` | The hosts in `api_hosts` |

For Google Cloud and Azure, `keylatch run` also starts a loopback endpoint for the length of the run. It answers the SDK's token request with the placeholder, never the real token. For Google Cloud it writes the placeholder to a private file that `CLOUDSDK_AUTH_ACCESS_TOKEN_FILE` names, and it sets `CLOUDSDK_CONFIG` to an empty directory of the run, so `gcloud` and Google application default credentials do not pick up your own login. For Azure it sets `AZURE_CONFIG_DIR` to an empty directory of the run. The directories are removed when the run ends. Variables that would point an SDK at other credentials, such as `GOOGLE_APPLICATION_CREDENTIALS`, `AZURE_CLIENT_ID`, `AZURE_CLIENT_SECRET` or `AZURE_FEDERATED_TOKEN_FILE`, are removed from the command's environment; on Windows the names are matched without regard to case.

Which SDKs and tools pick these variables up is only partly proven. The tests prove that Keylatch sets them, that the loopback endpoint answers the metadata and managed-identity requests with the placeholder, and that the real token is never in the command, using stand-in servers. They do not prove how each SDK version discovers credentials, and issuance has not been verified against live Google Cloud or Azure accounts. Try your own tools before you rely on it.

## Mint policy

Each connection's `mint` policy in the operator's `config.json` sets the scope.

- `github-app`: `mint.github_app` sets the repositories, the permissions and `placeholder_callers`; see [Placeholder mode](placeholder.md#github-app-tokens).
- `gcp`: `mint.gcp` names the `service_account` to impersonate, the OAuth `scopes` a token may carry and `max_ttl` (1 to 3600 seconds, default 3600). The connection holds `service_account_key`, the key of an identity that has only the Service Account Token Creator role on the target.
- `azure`: `mint.azure` names the `resource` and `max_ttl` (1 to 5400 seconds, default 3600). The connection holds `tenant_id`, `client_id` and `client_secret`. For workload identity federation set `mint.azure.authentication` to `federated` and store `client_assertion` in the connection, a short-lived JWT from the external identity provider registered in Entra ID; a missing or refused assertion fails and does not fall back to a client secret. `api_hosts` is optional when the resource is `https://management.azure.com/`, `https://management.core.windows.net`, `https://graph.microsoft.com`, `https://vault.azure.net` or `https://storage.azure.com/`; any other resource needs it. `https://database.windows.net/` is refused, because SQL does not use HTTP.
- `oauth-refresh`: `mint.oauth` names the provider's `token_endpoint` (https, or http on a loopback address), the `scopes` a token may carry, `max_ttl` (1 to 5400 seconds, default 3600) and `api_hosts`, which is required: without it the run is refused. The connection holds `client_id`, `client_secret` and `refresh_token`.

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

The daemon mints the token the first time a request needs it and mints a fresh one shortly before it expires. It checks what each provider returns: Google's token is introspected for scopes and expiry, an Azure reply must match the requested resource and a lifetime within `max_ttl`, and an OAuth reply must report the requested scopes and a lifetime within `max_ttl`. A reply that does not match fails closed. A request that finds no token gets a `credential_unavailable` answer.

The GitHub App token in use is revoked when the run ends; a token replaced by a fresh one during a long run is wiped and expires on its own within the hour. Google Cloud, Azure and OAuth tokens cannot be revoked by Keylatch. Keylatch wipes them when the run ends and they expire on their own, so keep `max_ttl` short.

## Limits

- For Google Cloud, Azure and OAuth refresh only the `Authorization: Bearer` header is substituted; for GitHub App also `Authorization: token` toward the API and the password of git's Basic authentication toward `github.com`. A token in a URL, a query string or a request body counts as misuse and suspends the session.
- The token goes only to the bound hosts. A request to any other host is refused.
- Signed URLs do not work: `gsutil signurl` and similar calls need a private key, which the command does not hold.
- Tools that decode the token themselves fail on a placeholder. The `az` command-line tool is not supported. Azure Terraform providers that use managed identity are untested.
- Credentials already in your home directory, such as `~/.config/gcloud`, may win over the placeholder in an SDK's default credential chain. The command's home directory is not isolated.
- On macOS and Windows the command can reach the network directly, but it holds only placeholders.
- The system broker does not serve `minted` runs. They are served by the in-user `keylatchd serve`, so the broker's protection of keys and the store does not cover them: a minted connection's secret stays in your own vault. See [residual risk](../security/residual-risk.md).

## AWS and HashiCorp Vault

Both are listed and neither is available. Through `keylatchd` a run is refused with the reason; without a running daemon, `keylatch run` stops because the placeholder mode needs `keylatchd`.

- **AWS** (`aws`): AWS signs every request with the secret key inside the command. A placeholder cannot be swapped into a signature, and Keylatch cannot keep the key out of the command.
- **HashiCorp Vault** (`hashicorp-vault`): Vault dynamic secrets are database or AWS credentials that the command uses itself, over protocols Keylatch cannot swap values in.

## Audit

Every mint writes one `mint` audit event with no token; a policy refusal and the end of a session write further `mint` events. The session writes `proxy_session` events when it opens and closes, and a `proxy_substituted` event the first time a token is swapped in for a host. A token the provider refused or returned wrongly is also written as a `mint` event with an error outcome. Without a writable audit log nothing is minted.
