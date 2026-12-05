---
title: Backends
---

# Backends

Setup for each backend is in **[docs/backends/index.md](backends/index.md)**. This page says which backends are supported, what "supported" means, and which backends are not in this release.

`keylatch setup vault` prints the same tiers; they come from the support manifest (`internal/manifest/manifest.go`).

## What a supported backend has passed

A backend is supported only when all of these hold:

| | Requirement |
|---|---|
| Compliance | `internal/backendtest` compliance suites pass against a hermetic fake in `go test ./...`, and the live suite (`backendtest.RunLiveCompliance`) passes against the real tool or a disposable copy of the service in CI. The live suite checks not-found, round trip, an overwrite read by a second instance (no stale cache), delete then re-create, metadata-only listing, and that errors never carry a stored value. |
| Credentials | The credential comes only from `keylatch setup vault` (`credential_ref`, wrapped by the KEK) or, when the config allows it, the environment. A vendor SDK may not pick one up by itself: Vault SDK variables are ignored, and the AWS default chain is used only with `backends.<id>.ambient_credentials`. |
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
| `keychain` | supported | per-OS job on Linux and Windows | This computer's OS keychain (macOS login keychain, Secret Service, Windows Credential Manager). It has no sync or recovery and no per-read presence prompt. See [OS keychain backend](backends/keychain.md). |
| `file` | preview | — | Not recommended: keylatch holds the secrets. Keylatch's own encrypted store, not a password manager; recovery, integrity and migration are unproven. See [file backend](backends/file.md) and [moving off the file backend](backends/moving-off-file.md). |
| `keeper`, `lastpass`, `proton-pass` | removed | — | The vendor CLI keeps its own session that an agent can call directly, so Keylatch cannot broker it. A config that names one fails with an error that names it and lists the supported managers. |

## Backends that are not in this release

`gcp-sm`, `azure-kv`, `doppler`, `infisical`, `op-connect` and `bws` are not in this release. Each has scheduled live jobs in `security.yml` (GitHub Environment `backends-live`, owner-held secrets, default branch only), but none has a passing live run, so none meets the bar above. They are compiled only into a build made with the `experimental` tag (see [experimental features](experimental.md)); a release binary that is asked for one stops with a message that names it and says it is not in this release.

If you used one, move your secrets to `op`, `bw`, `keychain`, `vault`, `aws-sm` or `sops`: run `keylatch setup vault` and pick the new backend, then connect each provider again ([moving off the file backend](backends/moving-off-file.md)). To keep a secret where it is without making that store the backend, store a reference with `--provider-ref` ([external references](backends/external-references.md)).

## Changes in this release that may need action

- `vault` and `aws-sm` endpoints must use `https` unless the host is loopback.
- `vault` no longer reads `VAULT_TOKEN`, `VAULT_HEADERS`, `VAULT_NAMESPACE` or `VAULT_SKIP_VERIFY` through the Vault SDK. Store the token with `keylatch setup vault vault`, or allow environment credentials (`KEYLATCH_VAULT_TOKEN`, `VAULT_TOKEN`) with `backends.vault.allow_env_credentials`.
- `aws-sm` without a stored credential needs `backends.<id>.ambient_credentials: true` to use an instance role, workload identity, SSO or a profile. `AWS_ENDPOINT_URL` no longer redirects `aws-sm`; use `KEYLATCH_AWS_SM_ENDPOINT`.
- A `vault` secret with several fields and no `value` field is refused instead of returning an arbitrary field.
- A missing `sops` file is reported as a configuration error, not a missing secret.
