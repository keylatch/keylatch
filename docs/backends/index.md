---
title: Backends
---

# Backends

Keylatch has 16 credential store backends. Five are supported: `op`, `bw`, `vault`, `aws-sm` and `sops`. Two are preview and open without an opt-in: `keychain` (this computer's OS keychain) and `file` (not recommended: keylatch holds the secrets). The others open only with `KEYLATCH_ALLOW_UNSUPPORTED_BACKEND` or not at all; [backends.md](../backends.md) gives the reason for each and what "supported" requires.

Set the active backend:

```bash
keylatch config set backend op
```

`KEYLATCH_BACKEND=<name>` selects a backend only while `backend` is unset in `config.json`; the config value wins. `keylatch setup vault` prints every backend with its support tier.

---

## Capabilities matrix

| Backend | Config key | Platform | Encrypted | Biometric | Team sharing | Offline | Required binary |
|---------|-----------|----------|:---------:|:---------:|:------------:|:-------:|-----------------|
| OS keychain | `keychain` | macOS, Linux, Windows | Yes (system) | No | No | Yes | — |
| Encrypted file (not recommended) | `file` | All | Yes (XChaCha20) | No | No | Yes | — |
| 1Password | `op` | All | Yes | Yes | Yes | No | `op` v2+ |
| Bitwarden | `bw` | All | Yes | No | Yes | Partial | `bw` |
| HashiCorp Vault | `vault` | All | Yes | No | Yes | No | `vault` |
| AWS Secrets Manager | `aws-sm` | All | Yes (cloud) | No | Yes | No | — (AWS SDK) |
| 1Password Connect | `op-connect` | All | Yes | No | Yes | No | — (HTTP) |
| GCP Secret Manager | `gcp-sm` | All | Yes (cloud) | No | Yes | No | — (GCP SDK) |
| Azure Key Vault | `azure-kv` | All | Yes (cloud) | No | Yes | No | — (Azure SDK) |
| Doppler | `doppler` | All | Yes (cloud) | No | Yes | No | — (HTTP) |
| Infisical | `infisical` | All | Yes (cloud) | No | Yes | No | — (HTTP) |
| Bitwarden Secrets Manager | `bws` | All | Yes (cloud) | No | Yes | No | `bws` |
| SOPS (age) | `sops` | All | Yes (file) | No | Yes | Yes | — (built in) |

---

## Setup

### `keychain` — OS keychain (preview)

Keeps each secret as one item in this computer's credential store: the macOS login keychain, the Linux Secret Service, or Windows Credential Manager. It has no sync, sharing or recovery, and a config backup does not contain its values. It is unavailable, with the reason, in a headless Linux session, a container, a macOS build without cgo and a Windows service account; it never falls back to a file. See [OS keychain backend](keychain.md).

```bash
keylatch setup vault keychain
keylatch connection add openrouter
```

---

### `file` — Encrypted file (preview, not recommended)

Not recommended: keylatch holds the secrets. It stores credentials in `~/.keylatch/vault/` as XChaCha20-Poly1305 AEAD-encrypted blobs (AES-256-GCM in FIPS builds compiled with `-tags=fips`) and requires no external services. The encryption key (DEK) is wrapped by a KEK derived from a vault identity held in the
OS keyring (macOS Keychain or Secret Service). Hosts without a keyring use a passphrase
asked on a terminal; only the operator's config can allow a plaintext identity file. The identity sits in the
same OS keyring, so any process of your user that can read the keyring and the vault files can decrypt
every secret. See [File backend](file.md#where-the-vault-identity-lives).

```bash
keylatch config set backend file
keylatch setup vault file   # creates ~/.keylatch/vault/ with mode 0700 and initializes keyring
keylatch connection add openrouter
```

Override the vault directory:

```bash
export KEYLATCH_VAULT_PATH=/custom/path/vault
```

`KEYLATCH_ALLOW_UNSUPPORTED_BACKEND=file` is accepted and does nothing. See [backends/file.md](file.md) for full security
invariants.

---

### `op` — 1Password CLI

Delegates all storage to 1Password via the `op` CLI (version 2+). Keylatch writes items tagged `Keylatch` in the configured vault.

```bash
op signin
keylatch config set backend op
keylatch connection add openrouter
```

CI / non-interactive:

```bash
export OP_SERVICE_ACCOUNT_TOKEN="ops_..."
export KEYLATCH_BACKEND=op
keylatch connection add openrouter
```

| Env var | Purpose |
|---------|---------|
| `KEYLATCH_OP_VAULT` | Vault name (default: `Keylatch`) |
| `KEYLATCH_OP_BIN` | Path to `op` binary (default: PATH) |

For CI, store the service account token with `keylatch setup vault op` (see [Backend credentials](#backend-credentials)); an exported `OP_SERVICE_ACCOUNT_TOKEN` is refused unless `backends.op.allow_env_credentials` is `true`.

**Headless, from a file.** `KEYLATCH_OP_SERVICE_ACCOUNT_TOKEN_FILE` names a file that holds the service account token, such as a Docker secret. It must be a regular file that no group or other user can write, owned by the user keylatch runs as or by root. It is checked when the backend opens and read again for each `op` call, so a replaced file is picked up without a restart, and the token reaches `op` only in that process's environment. Setting it together with `OP_SERVICE_ACCOUNT_TOKEN` is refused. The container recipe uses it; see [Run the gateway in Docker](../guides/docker.md#1password).

---

### `bw` — Bitwarden / Vaultwarden

Delegates storage to the Bitwarden CLI (`bw`). Works with hosted Bitwarden and self-hosted Vaultwarden instances.

```bash
keylatch setup vault bitwarden
keylatch config set backend bw
keylatch connection add openrouter
```

| Env var | Purpose |
|---------|---------|
| `KEYLATCH_BW_SERVER` | Vaultwarden server URL (`https://` required) |
| `KEYLATCH_BW_BIN` | Path to `bw` binary (default: PATH) |
| `KEYLATCH_BW_FOLDER` | Filter items by folder name |
| `KEYLATCH_BW_COLLECTION` | Filter items by collection ID |

**Folder.** With a folder configured, only items in that folder are listed or read; a new item is created in it.

**Server check.** When a server is configured (`KEYLATCH_BW_SERVER` or `bw.server`), `bw config server` must name the same server or the backend refuses with `ErrServerMismatch` before it sends anything. Run `bw config server <url>` to fix it.

**Organization collections.** To keep items in an organization's shared collections, give each namespace a collection:

```bash
ORG_ID=00000000-0000-0000-0000-000000000000
keylatch setup --non-interactive --vault bitwarden --organization-id "$ORG_ID" --server https://vault.example.com \
  --namespace work=Work/infra --namespace ops=Ops
```

which stores, in `config.json`:

```json
{ "bw": { "organization_id": "<org-id>", "namespaces": { "work": "Work/infra", "ops": "Ops" } } }
```

A path `work/deploy/api_key` is then created with the organization ID and the ID of the collection named `Work/infra` (resolved once per process with `bw list collections --organizationid <org-id>`), and is looked up only in that collection. A namespace with no entry — including `default` — is refused with `ErrNamespaceUnmapped` before any `bw` call. `bw.namespaces` needs `bw.organization_id` and replaces `bw.folder` and `bw.collection`.

**Headless login.** For a gateway with nobody at a prompt (the container image), three files replace `keylatch setup vault bitwarden`:

| Env var | File content |
|---------|--------------|
| `KEYLATCH_BW_CLIENTID_FILE` | API key `client_id` |
| `KEYLATCH_BW_CLIENTSECRET_FILE` | API key `client_secret` |
| `KEYLATCH_BW_PASSWORD_FILE` | Master password |

The [personal API key](https://bitwarden.com/help/personal-api-key/) logs the CLI in, but the vault stays locked until the master password unlocks it, so all three are needed. When the CLI is not logged in, keylatch runs `bw login --apikey` with the client id and secret in that process's environment only, then `bw unlock --raw --passwordfile <file>`, so `bw` reads the password itself. The session is kept in memory: it is never sealed to `sessions/`, and neither `BW_SESSION` nor a sealed session is read in this mode. When `bw` reports the vault locked (the session expired), keylatch unlocks once more and retries. Each file must be a regular file that no group or other user can write, owned by the user keylatch runs as or by root; it is checked before every read. The container recipe holds them as Docker secrets; see [Run the gateway in Docker](../guides/docker.md#bitwarden).

**Session.** `keylatch setup vault bitwarden` seals the session token under the vault key (the same key that wraps the keyring) in `sessions/bw.session.enc`, keeps only its expiry beside it, and never writes it in plaintext. The session lasts 1 hour by default; `--ttl` or `bw.session_ttl` (a duration such as `30m`) sets it, up to 8 hours. The gateway holds the token in memory while it runs. `bw lock` deletes the sealed session and any `sessions/bw.session` plaintext file an earlier version left; `keylatch doctor` fails (`backend.bw_session_file`) while one is present.

---

### `vault` — HashiCorp Vault KV

Reads and writes a KV v2 mount (default `secret`) or a KV v1 mount. Every `Get` reads Vault; nothing is cached. A secret is stored under the field `value`; a secret with one string field is read as that field, and one with several fields and no `value` is refused rather than guessed.

```bash
keylatch setup vault vault                     # token, or AppRole role_id + secret_id
keylatch config set backends.vault.credential_ref vault
export KEYLATCH_VAULT_ADDR=https://vault.example.com:8200
keylatch config set backend vault
```

| Env var | Purpose |
|---------|---------|
| `KEYLATCH_VAULT_ADDR` (`VAULT_ADDR`) | Server URL; `https` unless loopback. Default `http://127.0.0.1:8200` |
| `KEYLATCH_VAULT_MOUNT` | KV mount (default `secret`) |
| `KEYLATCH_VAULT_KV_VERSION` | `1` or `2` (default `2`) |
| `KEYLATCH_VAULT_NAMESPACE` (`VAULT_NAMESPACE`) | Vault Enterprise namespace |

The Vault SDK's own variables (`VAULT_TOKEN`, `VAULT_HEADERS`, `VAULT_SKIP_VERIFY`, `VAULT_CACERT`, ...) are ignored, so a token in the environment is used only through `backends.vault.allow_env_credentials`. An AppRole token is revoked when the backend closes. Delete on KV v2 soft-deletes the latest version, which Vault can undelete. `List` walks sub-folders and returns at most 10,000 paths.

### `aws-sm` — AWS Secrets Manager

```bash
keylatch setup vault aws-sm                    # access_key_id + secret_access_key
keylatch config set backends.awssm.credential_ref aws-sm
export KEYLATCH_AWS_SM_REGION=eu-west-1
keylatch config set backend aws-sm
```

On EC2, ECS, EKS or with SSO, skip the login and let the AWS SDK chain supply credentials by setting `"backends": {"awssm": {"ambient_credentials": true}}` in `config.json`. Without a stored key pair and without that setting the backend refuses to open. With a stored key pair no profile, SSO cache or `AWS_*` variable is read.

| Env var | Purpose |
|---------|---------|
| `KEYLATCH_AWS_SM_REGION` (`AWS_REGION`) | Region (required) |
| `KEYLATCH_AWS_SM_ENDPOINT` | Endpoint override (VPC endpoint, emulator); `https` unless loopback. `AWS_ENDPOINT_URL` is ignored |
| `KEYLATCH_AWS_SM_FORCE_DELETE` | `true` deletes without the recovery window |

A secret name uses letters, digits and `/_+=.@-`. Delete keeps the AWS recovery window by default; setting the same name again restores the secret first. A value that is not UTF-8 is stored as `SecretBinary`.

### Opt-in and refused backends

These need `KEYLATCH_ALLOW_UNSUPPORTED_BACKEND=<key>` (or cannot be enabled at all); see [backends.md](../backends.md#support-status) for why. `gcp-sm` and `azure-kv` use their SDK's default credential chain only with `backends.<id>.ambient_credentials: true`.

| Backend | Config key | Docs |
|---------|-----------|------|
| 1Password Connect | `op-connect` | [1Password Connect docs](https://developer.1password.com/docs/connect/) |
| GCP Secret Manager | `gcp-sm` | [GCP docs](https://cloud.google.com/secret-manager/docs) |
| Azure Key Vault | `azure-kv` | [Azure docs](https://learn.microsoft.com/en-us/azure/key-vault/) |
| Doppler | `doppler` | [doppler.com/docs](https://docs.doppler.com) |
| Infisical | `infisical` | [infisical.com/docs](https://infisical.com/docs) |
| Bitwarden Secrets Manager | `bws` | [bitwarden.com/help/secrets-manager-cli](https://bitwarden.com/help/secrets-manager-cli/) |

Doppler secret names are upper-case only (letters, digits and `_`), so use names such as `STRIPE_API_KEY`. `gcp-sm` names use letters, digits, `-` and `_` and no `/`.

---

## Read-only backends for machine secrets

Two backends read secrets that a team already keeps elsewhere: `sops` (supported) and `bws` (opt-in). Both are read-only: Keylatch never writes to them, and a `keylatch connection add` against them is refused.

### `bws` — Bitwarden Secrets Manager

A machine account's access token is held by Keylatch and given to the `bws` CLI in the CLI's environment, never on its command line. The CLI runs with a private home directory that is removed when the backend closes, so its state file does not land in your account.

```bash
keylatch setup vault bws                       # stores the access token wrapped by the KEK
keylatch config set backends.bws.credential_ref bws
export KEYLATCH_BWS_PROJECT_ID=<project uuid>    # the project this backend reads
```

A path is the secret's key name (`stripe/api_key`), or the secret's UUID. A key shared by several secrets in the project is refused; use the UUID. `server_url` points the CLI at a self-hosted server and must use `https`.

Writes are refused because `bws secret create` takes the value as an argument, which would show it in the process list. Create and rotate secrets in Bitwarden.

### `sops` — SOPS files encrypted to age

The daemon decrypts a SOPS file in memory with an age identity it holds, returns the one value asked for and wipes the rest; the identity is wiped when the backend closes. The plaintext is never written to disk and no `sops` or `age` binary is run. JSON, YAML and dotenv files are read.

```bash
keylatch setup vault sops                      # stores the age identity (AGE-SECRET-KEY-1...)
export KEYLATCH_SOPS_FILE=/srv/app/secrets.enc.yaml
```

A path is the key path in the file: `db/password` for nested files, `API_KEY` for dotenv, `hosts/0` for a list element. `list` shows the key paths without decrypting anything.

A missing file is reported as a configuration error, not as a missing secret. A key whose name contains `/` cannot be addressed by a path and is not listed. Limits: only age recipients are read (not KMS, PGP, passphrase or plugin recipients). The whole-file MAC is verified, so a value that was removed, added or reordered after SOPS wrote the file is refused; files written with `sops --mac-only-encrypted` cannot be verified here and are refused unless `verify_mac` is set to `false`. Encrypted comments are accepted.

---

## Headless CI — using the encrypted vault without a prompt

The `file` backend (not recommended, see above) derives its KEK from a vault identity in the OS keyring, or from a
plaintext identity file when the operator's config allows one (`scripts/ci-operator-config.sh`
does that on CI runners). No passphrase is required then. In CI you have two options:

### Option 1 — `--provider-ref` (no local vault required)

Resolve credentials directly from an external store at connect time. The vault
passphrase is never involved:

```bash
# 1Password service account (set OP_SERVICE_ACCOUNT_TOKEN in CI)
keylatch connection add openrouter --provider-ref api_key=op://CI-Vault/OpenRouter/api_key

# AWS Secrets Manager (IAM role or AWS_ACCESS_KEY_ID / AWS_SECRET_ACCESS_KEY)
keylatch connection add openrouter --provider-ref api_key=aws-sm://us-east-1/openrouter-api-key

# HashiCorp Vault (VAULT_TOKEN / VAULT_ADDR)
keylatch connection add openrouter --provider-ref api_key=hashivault://secret/openrouter#api_key
```

### Option 2 — file backend with `allow_insecure_file_kek`

On a runner with no OS keyring and no terminal, `keylatch setup` keeps the vault identity in a plaintext file next to the vault only when `allow_insecure_file_kek` is set in the operator's own config file (the default config path under the account's home); no flag or environment variable can set it. Any process on the runner can decrypt the vault, so use it only for throwaway runners, and expect `keylatch doctor` to fail on `backend.kek` there.

### Recommendation

For ephemeral CI pipelines (GitHub Actions, GitLab CI, CircleCI) the
`--provider-ref` approach (Option 1) is preferred because it avoids storing a
vault file in the runner at all — credentials are fetched from a managed secret
store on demand and never written to disk by keylatch.

**Note**: `KEYLATCH_PASSPHRASE` has no effect on the `file` backend.
The passphrase env var is not read during setup or credential access.

---

## Backend credentials

Remote backends (`op`, `opconnect`, `vault`, `awssm`, `gcpsm`, `azurekv`, `doppler`, `infisical`, `bws`, `sops`) authenticate with a credential: a service account or Connect token, a Vault token or AppRole, an AWS key pair, a Google credentials file, an Azure client secret, a Doppler token, an Infisical client ID and secret, a Secrets Manager machine-account token, an age identity. Keep it out of the environment:

```bash
keylatch setup vault vault     # prompts on the terminal, stores it wrapped by the KEK
```

`setup vault <vault>` is human-only: it needs an interactive terminal, refuses agent sessions, asks a human to approve the change before it prompts, and takes the value from the prompt, never from a flag or a pipe. It sets `backends.<id>.credential_ref` in the config. The backend reads the stored credential first; a stale variable in the environment does not override it.

Credentials exported in the environment (`VAULT_TOKEN`, `AWS_ACCESS_KEY_ID`, `DOPPLER_TOKEN`, ...) are refused with an explanation unless the config sets `backends.<id>.allow_env_credentials` to `true`; `keylatch doctor` warns while it is on. Every command Keylatch runs for you (`keylatch run`, the gateway runtimes, the MCP `keylatch_run` tool) starts with these variables and all `KEYLATCH_*` variables removed from its environment, whatever the parent exported.

---

## Diagnostics

```bash
keylatch doctor           # check backend availability and auth state
keylatch doctor --json    # machine-readable output
```

## Switching backends

To migrate credentials from one backend to another:

1. Export from the current backend (or note the values).
2. `keylatch config set backend <new>`.
3. Re-connect with `keylatch connection add <provider>`.

There is no automated migration — credential values must be re-entered or scripted.

---

Also see: [docs/backends.md](../backends.md) for the original backend overview.
