---
title: Secret managers
description: HashiCorp Vault, AWS Secrets Manager and SOPS files. Supported; set up with keylatch setup vault, named by setup --advanced.
---

# Secret managers

Besides the three vaults `keylatch setup` offers, `keylatch setup vault <name>` can set up HashiCorp Vault, AWS Secrets Manager and SOPS files. `keylatch setup --advanced` names them. All three are Supported in the support manifest, and each has a live suite in CI: a Vault dev server, a moto server for AWS and files written by the `sops` tool.

`gcp-sm`, `azure-kv`, `doppler`, `infisical`, `op-connect` and `bws` are not in this release. The security workflow has scheduled live jobs for them, but none has a passing run, so none is offered.

## HashiCorp Vault KV (`vault`)

Reads and writes a KV v2 mount (default `secret`) or a KV v1 mount. Every read goes to Vault; nothing is cached. A secret is stored under the field `value`; a secret with one string field is read as that field, and one with several fields and no `value` is refused rather than guessed. It authenticates with a token or an AppRole.

```bash
keylatch setup vault vault
keylatch config set backends.vault.credential_ref vault
keylatch config set backend vault
```

| Variable | Purpose |
|---------|---------|
| `KEYLATCH_VAULT_ADDR` (`VAULT_ADDR`) | Server URL; `https` unless loopback. Default `http://127.0.0.1:8200` |
| `KEYLATCH_VAULT_MOUNT` | KV mount (default `secret`) |
| `KEYLATCH_VAULT_KV_VERSION` | `1` or `2` (default `2`) |
| `KEYLATCH_VAULT_NAMESPACE` (`VAULT_NAMESPACE`) | Vault Enterprise namespace |

The Vault SDK's own variables (`VAULT_TOKEN`, `VAULT_HEADERS`, `VAULT_SKIP_VERIFY`, `VAULT_CACERT`) are ignored. An AppRole token is revoked when the vault closes. Delete on KV v2 soft-deletes the latest version. `List` walks sub-folders and returns at most 10,000 paths. A connection can reference an item with `hashivault://mount/path#field`.

## AWS Secrets Manager (`aws-sm`)

```bash
keylatch setup vault aws-sm
keylatch config set backends.awssm.credential_ref aws-sm
keylatch config set backend aws-sm
```

Set the region with `KEYLATCH_AWS_SM_REGION` (or `AWS_REGION`). On EC2, ECS, EKS or with SSO, skip the login and let the AWS SDK chain supply credentials with `"backends": {"awssm": {"ambient_credentials": true}}` in `config.json`. Without a stored key pair and without that setting the vault refuses to open; with a stored key pair no profile, SSO cache or `AWS_*` variable is read. `KEYLATCH_AWS_SM_ENDPOINT` overrides the endpoint (`https` unless loopback), and `KEYLATCH_AWS_SM_FORCE_DELETE=true` deletes without the recovery window. A value that is not UTF-8 is stored as `SecretBinary`. A connection can reference a secret with `aws-sm://region/secret[#key]`.

## SOPS files (`sops`)

Read-only: Keylatch never writes to it, and `keylatch connection add` against it is refused. The daemon decrypts a SOPS file encrypted to age in memory with an age identity it holds, returns the one value asked for and wipes the rest. No `sops` or `age` binary runs, and the plaintext is never written to disk. JSON, YAML and dotenv files are read.

```bash
keylatch setup vault sops
```

Point `KEYLATCH_SOPS_FILE` at the file. A path is the key path in the file: `db/password` for nested files, `API_KEY` for dotenv, `hosts/0` for a list element. Only age recipients are read (not KMS, PGP, passphrase or plugin recipients). The whole-file MAC is verified, so a value removed, added or reordered after SOPS wrote the file is refused; files written with `sops --mac-only-encrypted` cannot be verified and are refused unless `verify_mac` is set to `false`.

## The file vault

`keylatch setup vault file` creates an encrypted file vault that Keylatch holds itself. It is Preview and not recommended: Keylatch holds the secrets, and the key that unwraps them sits in the same OS keyring or behind a passphrase on the same machine. Prefer the OS keychain, 1Password or Bitwarden.
