---
title: What keylatch keeps
description: What keylatch itself stores on your machine, and what stays in your vault.
---

# What keylatch keeps

Your secrets stay in the vault you already use. This page lists what keylatch stores itself. `keylatch doctor --paths` prints the locations.

## Its own keys and configuration

- The vault key hierarchy: a keyring that wraps the keys, and the key-encryption key that unlocks it. The key-encryption key lives in the OS keystore, or under a passphrase when none is available.
- The gateway signing key that signs session tokens.
- `config.json`, the policy files, the audit log and its salt, and the approval records.

None of these holds a provider key. `keylatch config backup` saves the configuration without secret values ([Backup](backup.md)).

## Vault access credentials

To open your vault, keylatch may need a credential of its own, such as a Bitwarden API key, a 1Password service-account token or a Vault token. `keylatch setup vault` stores it wrapped by the key-encryption key. Where a job exports it in the environment instead, keylatch refuses it unless the backend's `allow_env_credentials` setting is on. Keylatch removes backend credentials from the environment of every command it runs.

## The `file` backend: not recommended

With the `file` backend keylatch holds the secrets itself, as encrypted files on disk. Recovery, integrity and migration are unproven, so it is unavailable by default and opens only when you name it in `KEYLATCH_ALLOW_UNSUPPORTED_BACKEND`. Prefer a vault. See [File backend](backends/file.md).

## The broker store

When you install the broker (`sudo keylatch setup broker`) and adopt your secrets (`keylatch broker adopt`), the secrets of the in-user install move into the broker's own store. That store, the policy and the audit log then belong to the broker's OS user, and a process running as you cannot read them. This is how the broker works today; see [The Linux broker](guides/broker-linux.md) and [The macOS and Windows broker](guides/broker-macos-windows.md).

## What it does not keep

- Provider keys that stay in your vault: keylatch reads them when a request needs one and does not copy them to disk.
- Anything sent to us: keylatch sends no telemetry ([Telemetry](telemetry.md)).
