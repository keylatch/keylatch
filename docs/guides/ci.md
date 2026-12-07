---
title: CI
description: Run Keylatch in GitHub Actions and GitLab CI, with a job identity instead of a long-lived credential.
---

# CI

In CI, point Keylatch at an external vault with a service account, and let the job prove who it is with the OIDC token its CI provider issues. No vault file is stored in the CI system and no passphrase is needed.

## A service account for the vault

1. Create a service account for the vault: `OP_SERVICE_ACCOUNT_TOKEN` for 1Password, or a Bitwarden session. Store it as a masked, protected CI secret.
2. Keep the provider credential in that vault. CI only references it.
3. Install the release for your runner. See [Installation](../installation.md) and [Verifying releases](../verifying-releases.md).
4. Scope the service account to the one vault the job needs: a job that can run arbitrary code can read anything the runner can read.

```yaml
steps:
  - name: Set up Keylatch
    run: keylatch setup --non-interactive --vault 1password
    env:
      OP_SERVICE_ACCOUNT_TOKEN: ${{ secrets.OP_SERVICE_ACCOUNT_TOKEN }}

  - name: Connect the provider by reference
    run: keylatch connection add openrouter --non-interactive --provider-ref api_key=op://CI/OpenRouter/api_key
    env:
      OP_SERVICE_ACCOUNT_TOKEN: ${{ secrets.OP_SERVICE_ACCOUNT_TOKEN }}

  - name: Run a script with credentials
    run: keylatch run --clean-env --runtime gateway openrouter -- python3 my_script.py
    env:
      OP_SERVICE_ACCOUNT_TOKEN: ${{ secrets.OP_SERVICE_ACCOUNT_TOKEN }}
```

The complete workflows are [`github-actions.yml`](../integrations/examples/ci/github-actions.yml) and [`gitlab-ci.yml`](../integrations/examples/ci/gitlab-ci.yml). `--clean-env` stops the runner's environment variables from reaching the child. `keylatch run` never prints the credential to standard output or the job log.

## Job identity

A CI job proves who it is with the OIDC token its CI provider issues, instead of holding a long-lived Keylatch credential. `keylatch setup ci` verifies that token against the trust entries in your `config.json` and limits the rest of the job to the connections the matching entry lists.

## Trust configuration

Add `ci.trust` to the operator's `config.json`:

```json
{
  "version": 1,
  "ci": {
    "trust": [
      {
        "provider": "github-actions",
        "audience": "keylatch-ci",
        "repositories": ["acme/app"],
        "refs": ["refs/heads/main", "refs/tags/v*"],
        "environments": ["production"],
        "job_workflow_refs": ["acme/app/.github/workflows/deploy.yml@refs/heads/main"],
        "connections": ["github-app"],
        "max_ttl": 900
      }
    ]
  }
}
```

A token is accepted only when every field that is set matches:

| Field | Meaning |
|-------|---------|
| `provider` | `github-actions` or `gitlab`. |
| `issuer`, `jwks_url` | Override the provider's issuer and key set URL (self-managed GitLab). Both must be https. |
| `audience` | Required. The token must carry exactly this audience. |
| `repositories` | Required. `owner/name` (the project path on GitLab); `*` matches one path segment. `*` alone is rejected. |
| `refs` | Required. Full refs: `refs/heads/main`, `refs/tags/v*`. The ref keeps its kind, so a tag named `main` never matches the branch `main`. A bare `main` is rejected. |
| `environments` | The deployment environment claim, when set. |
| `job_workflow_refs` | The `job_workflow_ref` claim (`ci_config_ref_uri` on GitLab), when set. |
| `connections` | Required. The only connections the session may use. |
| `max_ttl` | Session lifetime in seconds, 1-3600 (default 3600). The session also ends with the token. |

Verification fails closed: an unreachable key set, an unsigned or `alg: none` token, a missing `exp`, or a token whose signing key is not in the issuer's key set is refused.

## GitHub Actions

```yaml
permissions:
  id-token: write
  contents: read
steps:
  - uses: keylatch/keylatch/actions/setup@<commit sha>
    with:
      version: <release tag>
      audience: keylatch-ci
  - run: keylatch run --repo acme/app github-app -- gh api /repos/acme/app
```

`actions/setup` downloads the release you pin, verifies the cosign signature on its checksums and the archive's checksum, puts `keylatch` on `PATH`, and runs `keylatch setup ci`. There is no "latest": a job that does not name a version fails.

The runner needs the connection's backend credentials from its own federation (below) and an operator config with the `ci.trust` entry.

## GitLab CI

```yaml
job:
  id_tokens:
    KEYLATCH_CI_ID_TOKEN:
      aud: keylatch-ci
  script:
    - keylatch setup ci --provider gitlab --env-file "$CI_PROJECT_DIR/keylatch.env"
    - export "$(cat "$CI_PROJECT_DIR/keylatch.env")"
    - keylatch run --repo acme/app github-app -- gh api /repos/acme/app
```

## What `setup ci` writes in a job

`keylatch setup ci` never prints a token or a secret. It writes a session record (provider, repository, ref, environment, connections, expiry; no secret) under `$RUNNER_TEMP/keylatch`, appends `KEYLATCH_CI_SESSION=<path>` to `$GITHUB_ENV` or `--env-file`, and prints one JSON line without values to standard error, which is the job log:

```json
{"event":"ci.exchange","outcome":"ok","provider":"github-actions","repository":"acme/app","ref":"refs/heads/main","connections":["github-app"],"expires":"2026-10-16T12:00:00Z"}
```

While `KEYLATCH_CI_SESSION` is set, `keylatch run` and the MCP `keylatch_run` tool refuse every connection outside the session and stop at its expiry. A session record that cannot be read denies everything. The variable only narrows what the job may do; unsetting it returns to the ordinary policy.

## Backend credentials

Add a `cloud` object to a trust entry to prepare the cloud SDK's workload identity credentials after Keylatch verifies the job token:

| Provider | `cloud` configuration | Exported variables |
| --- | --- | --- |
| AWS | `{"provider":"aws","role_arn":"arn:aws:iam::123456789012:role/ci","region":"eu-west-1"}` | `AWS_WEB_IDENTITY_TOKEN_FILE`, `AWS_ROLE_ARN`, `AWS_ROLE_SESSION_NAME`, optional `AWS_REGION` |
| GCP | `{"provider":"gcp","workload_identity_provider":"//iam.googleapis.com/projects/123/locations/global/workloadIdentityPools/ci/providers/github","service_account":"ci@project.iam.gserviceaccount.com"}` | `GOOGLE_APPLICATION_CREDENTIALS` pointing to an external-account credential file; service-account impersonation is optional |
| Azure | `{"provider":"azure","tenant_id":"11111111-2222-3333-4444-555555555555","client_id":"aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"}` | `AZURE_FEDERATED_TOKEN_FILE`, `AZURE_TENANT_ID`, `AZURE_CLIENT_ID` |

The trust entry's audience must also be accepted by the cloud provider's federation configuration. Configure that provider to trust only the intended issuer, repository and job identity. Keylatch verifies its own trust rules first; the cloud SDK exchanges the token with the provider when it needs credentials. The provider still decides whether to grant access.

Each exchange writes its OIDC token into a separate private directory under the session directory, with a private token file. The GCP credential file contains a path to that token, not the token itself. Keep these files out of artifacts and caches and remove the runner's temporary directory after the job. Tokens and cloud credentials are never printed to the job log. The `aws-sm` backend uses this default credential chain; existing static environment credentials can take precedence in an SDK, so remove those when using federation.

These variables give the runner's own tools and the secret-manager backends access to the cloud. They are not minted credentials. A connection that mints its credential is served through a placeholder session; AWS and HashiCorp Vault connections are unavailable. See [Minted mode](../modes/minted.md).

Without `cloud`, configure the SDK's workload identity separately or use a machine account from the CI secret store.
