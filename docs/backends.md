---
title: Backends
since: 0.1.0
---

# Backends

Setup for each backend is in **[docs/backends/index.md](backends/index.md)**. This page says which backends are supported, what "supported" means, and why each other backend is not.

`keylatch setup vault` prints the same tiers; they come from the support manifest (`internal/manifest/manifest.go`).

## What a supported backend has passed

A backend opens without `KEYLATCH_ALLOW_UNSUPPORTED_BACKEND` only when all of these hold:

| | Requirement |
|---|---|
| Compliance | `internal/backendtest` compliance suites pass against a hermetic fake in `go test ./...`, and the live suite (`backendtest.RunLiveCompliance`) passes against the real tool or a disposable copy of the service in CI. The live suite checks not-found, round trip, an overwrite read by a second instance (no stale cache), delete then re-create, metadata-only listing, and that errors never carry a stored value. |
| Credentials | The credential comes only from `keylatch setup vault` (`credential_ref`, wrapped by the KEK) or, when the config allows it, the environment. A vendor SDK may not pick one up by itself: Vault SDK variables are ignored, and the AWS, Google and Azure default chains are used only with `backends.<id>.ambient_credentials`. |
| Transport | `https` is required except to a loopback host; redirects are not followed with a token; response bodies are capped at 4 MiB. |
| Errors | Not-found is decided from the service's status code or error type, never confused with permission denied. Error text names paths, never values or tokens. |
| Storage | No value or token is written to disk; values are read live on every `Get`. |
| Docs | A setup section, the tier here and in the README, and the security notes. |

## Support status

| Backend | Tier | Live suite in CI | Why it has this tier |
|---|---|---|---|
| `op` | supported | nightly, real account | 1Password CLI. |
| `bw` | supported | per PR, disposable Vaultwarden | Bitwarden CLI, including Vaultwarden. |
| `vault` | supported | per PR, Vault dev server (KV v1, KV v2, AppRole) | Meets the bar above. |
| `aws-sm` | supported | per PR, moto Secrets Manager emulator | Meets the bar above. |
| `sops` | supported | per PR, files written by the `sops` tool | Meets the bar above; read-only. |
| `gcp-sm` | opt-in | nightly, test project (not yet passed) | No live suite has passed yet. Google publishes no Secret Manager emulator, so the suite runs nightly against a test project and the first green run is still to come. A name outside letters, digits, `-` and `_` (including any `/`) is refused. |
| `azure-kv` | opt-in | nightly, test vault (not yet passed) | No live suite has passed yet. The community emulator (lowkey-vault) cannot reproduce Entra authentication, and its image was not pinned by digest, so no per-PR job runs; the suite runs nightly against a throwaway vault. Delete leaves the secret in soft-delete; setting the same name again recovers it and writes a new version on top, so old versions come back. If the write fails after a successful recovery, the secret stays recovered with its old value. A name outside `[0-9a-zA-Z-]` or longer than 127 characters is refused, and only the 404 status counts as not found. |
| `doppler` | opt-in | nightly, test config (not yet passed) | No live suite has passed yet. Doppler is cloud only; the suite runs nightly against a throwaway config and the first green run is still to come. Until then Delete is checked only against a fake. |
| `infisical` | opt-in | none | No live suite has passed yet: it needs a self-hosted server with Postgres and Redis plus a bootstrap for the project and machine identity, and no job runs one. Set now updates an existing secret (PATCH, then create when it is missing), 403 and 429 are typed errors, and Close wipes the cached access token (request-scoped copies remain until garbage collection); these are checked only against a fake. |
| `bws` | opt-in | nightly, test project (not yet passed) | No live suite has passed yet. Bitwarden Secrets Manager is cloud only (Vaultwarden does not implement it); the suite runs nightly against a throwaway project and the first green run is still to come. |
| `op-connect` | opt-in | nightly, test vault (not yet passed) | No live suite has passed yet; the nightly job needs a 1Password Connect server. Set updates the existing item in place, a title shared by several items is an error, ids are escaped in the URL and only the password field is returned. Set reads the item and writes it back whole, so an edit made in 1Password between that read and the write is overwritten. The `op` CLI stays the 1Password path. |
| `keychain` | preview | per-OS job on Linux, macOS and Windows | This computer's OS keychain (macOS login keychain, Secret Service, Windows Credential Manager). It opens without an opt-in; it has no sync or recovery and no per-read presence prompt. See [OS keychain backend](backends/keychain.md). |
| `file` | preview | — | Not recommended: keylatch holds the secrets. Keylatch's own encrypted store, not a password manager; recovery, integrity and migration are unproven. It opens without an opt-in. See [file backend](backends/file.md) and [moving off the file backend](backends/moving-off-file.md). |
| `keeper`, `lastpass`, `proton-pass` | removed | — | The vendor CLI keeps its own session that an agent can call directly, so Keylatch cannot broker it. A config that names one fails with an error that names it and lists the supported managers. |

The nightly jobs (`integration-doppler`, `integration-gcp-sm`, `integration-bws`, `integration-azure-kv`, `integration-op-connect` in `.github/workflows/security.yml`) run on a schedule and on demand, and set `KEYLATCH_E2E_<ID>_REQUIRED=1`, so a missing setting fails the job. They read these repository secrets, which belong to the GitHub Environment `backends-live`; the owner creates it with deployment branches limited to `main`, so no other branch can read them:

| Backend | Secrets | Fixture |
|---|---|---|
| `doppler` | `DOPPLER_TEST_TOKEN`, `DOPPLER_TEST_PROJECT`, `DOPPLER_TEST_CONFIG` | A throwaway config; the token reads and writes that one config. |
| `gcp-sm` | `GCP_SM_TEST_KEY` (service-account key JSON), `GCP_SM_TEST_PROJECT` | A test project; the account holds Secret Manager Admin on it only. |
| `bws` | `BWS_TEST_ACCESS_TOKEN`, `BWS_TEST_PROJECT_ID` | A project holding one secret with key `keylatch-live-fixture` and value `keylatch-live-fixture-value`; the machine account reads it. |
| `azure-kv` | `AZURE_KV_TEST_VAULT_URL`, `AZURE_KV_TEST_TENANT_ID`, `AZURE_KV_TEST_CLIENT_ID`, `AZURE_KV_TEST_CLIENT_SECRET` | A throwaway vault with soft-delete on; the service principal gets, sets, lists, deletes and recovers secrets. Test secrets stay in soft-delete until the vault's retention ends. |
| `op-connect` | `OP_CONNECT_TEST_HOST`, `OP_CONNECT_TEST_TOKEN`, `OP_CONNECT_TEST_VAULT_ID` | A throwaway vault behind a Connect server; the token reads and writes that one vault. |

To run one locally, set the matching `KEYLATCH_E2E_<ID>_*` variables named in each package's `live_test.go` and run `go test -run Live` on that package. A backend is marked supported in the manifest only after its nightly job has passed.

An opt-in backend opens only while `KEYLATCH_ALLOW_UNSUPPORTED_BACKEND` names it; see [moving off the file backend](backends/moving-off-file.md#other-opt-in-backends). To keep a secret in one of them without making it the backend, store a reference with `--provider-ref` ([external references](backends/external-references.md)).

## Changes in this release that may need action

- `vault`, `doppler`, `infisical`, `op-connect` and `aws-sm` endpoints must use `https` unless the host is loopback.
- `vault` no longer reads `VAULT_TOKEN`, `VAULT_HEADERS`, `VAULT_NAMESPACE` or `VAULT_SKIP_VERIFY` through the Vault SDK. Store the token with `keylatch setup vault vault`, or allow environment credentials (`KEYLATCH_VAULT_TOKEN`, `VAULT_TOKEN`) with `backends.vault.allow_env_credentials`.
- `aws-sm`, `gcp-sm` and `azure-kv` without a stored credential need `backends.<id>.ambient_credentials: true` to use an instance role, workload identity, SSO or a profile. `AWS_ENDPOINT_URL` no longer redirects `aws-sm`; use `KEYLATCH_AWS_SM_ENDPOINT`.
- A `vault` secret with several fields and no `value` field is refused instead of returning an arbitrary field.
- `gcp-sm` refuses a secret name that is not 1-255 letters, digits, `-` or `_`; a `/` was never a valid part of a name.
- A missing `sops` file is reported as a configuration error, not a missing secret.
