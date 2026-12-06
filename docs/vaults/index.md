---
title: Choosing a vault
description: Where Keylatch keeps your keys. The OS keychain, 1Password or Bitwarden, and how to switch.
---

# Choosing a vault

A vault is where your keys live. Keylatch keeps your keys in the vault you already use and gives processes short-lived access to them; it does not need its own password manager. `keylatch setup` offers three vaults:

| Vault | Setup | Sync and sharing | Page |
|-------|-------|------------------|------|
| This computer's OS keychain | `keylatch setup vault keychain` | None. No recovery: a config backup does not hold the values | [OS keychain](os-keychain.md) |
| 1Password | `keylatch setup vault 1password` | Yes, through your 1Password account | [1Password](1password.md) |
| Bitwarden or Vaultwarden | `keylatch setup vault bitwarden` | Yes, through your Bitwarden account or server | [Bitwarden](bitwarden.md) |

Pick the OS keychain for one computer and no extra software. Pick 1Password or Bitwarden when you need sharing, recovery, or the same keys on more than one machine, or in CI. An unattended `keylatch setup --yes` with no `--vault` uses the OS keychain; it never picks a password manager for you.

```bash
keylatch setup vault
keylatch setup vault keychain
```

`keylatch setup vault` with no argument lists the vaults and their support level. `keylatch setup --advanced` also names the other vaults that `setup vault` can set up: HashiCorp Vault, AWS Secrets Manager and SOPS files. All three are supported; see [Secret managers](secret-managers.md).

## What each choice means for security

Without the [system broker](../guides/broker.md), a process running as you can read what your vault gives your account: an unlocked OS keychain, or a signed-in `op` or `bw` session. The broker moves the keys out of your account. See [residual risk](../security/residual-risk.md).

## Switching vaults

Choose a different vault at any time with `keylatch setup vault <vault>`, then connect your providers again with `keylatch connection add <provider>`, or move items to another vault with `setup vault --to`:

```bash
keylatch setup vault bitwarden
keylatch setup vault --to bw --map map.yaml --dry-run
```

`--to bw|op|broker` moves the items of the inventory named by `--map` into that vault. It makes the plan unless `--plan` names one, then imports it; `--dry-run` compares and writes nothing, and `--manifest-out` records a keyed hash for each item. A change of vault needs a person at a terminal: an unattended `setup` never changes a vault that is already set up unless you pass `--force`, and an agent session is refused.

The active vault is the `backend` setting in `config.json` (`keylatch config set backend <name>`). `KEYLATCH_BACKEND=<name>` selects a vault only while `backend` is unset; the config value wins.

## References instead of copies

A connection can point at an item that already lives in your vault instead of storing a second copy: `keylatch connection add <provider> --provider-ref api_key=op://vault/item/field`. Supported references are `op://`, `bw://`, `aws-sm://` and `hashivault://`. See [Connections](../get-started/connections.md).

## Vault credentials

A vault that needs its own credential (a 1Password service account token, a Vault token or AppRole, an AWS key pair, an age identity) keeps it out of the environment:

```bash
keylatch setup vault vault
```

`setup vault <vault>` is human-only: it needs an interactive terminal, refuses agent sessions, asks a person to approve the change before it prompts, and takes the value from the prompt, never from a flag or a pipe. Credentials exported in the environment (`VAULT_TOKEN`, `AWS_ACCESS_KEY_ID`) are refused unless the config sets `backends.<id>.allow_env_credentials` to `true`, and `keylatch doctor` warns while it is on. Every command Keylatch runs for you starts with these variables and all `KEYLATCH_*` variables removed from its environment.

## Support level of each vault

The vault names that `keylatch setup vault` and the `backend` setting accept, with their support level from the support manifest.

| Vault | Status | Notes |
|-------|--------|-------|
| `bw` | supported | Bitwarden CLI, including Vaultwarden servers |
| `op` | supported | 1Password CLI |
| `vault` | supported | HashiCorp Vault KV v1/v2, token or AppRole; live suite against a Vault dev server |
| `aws-sm` | supported | AWS Secrets Manager; live suite against an emulator |
| `sops` | supported | SOPS files encrypted to age, read-only; decrypted in memory by the daemon |
| `keychain` | supported | This computer's OS keychain (macOS Keychain, Secret Service, Windows Credential Manager); no sync or recovery |
| `file` | preview | Not recommended: Keylatch holds the secrets in its own encrypted files |

## Not in this release

The secret backends `gcp-sm`, `azure-kv`, `doppler`, `infisical`, `op-connect` and `bws` are not in this release; the security workflow has scheduled live jobs for them, but none has a passing run. Asking for one stops with a message that names it. Move to one of the vaults above with `keylatch setup vault`.

Check the state of your vault at any time:

```bash
keylatch doctor
```
