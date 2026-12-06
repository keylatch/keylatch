---
title: How Keylatch works
description: The gateway, session tokens, connections and templates, policy, the audit log, in-user mode compared with the broker, and what Keylatch stores itself.
---

# How Keylatch works

```text
Agent or script
  keylatch run
    -> gateway on 127.0.0.1:7878, or a placeholder, a local endpoint, a minted credential
      -> provider
Vault: OS keychain, 1Password, Bitwarden
Policy and audit log
System broker (optional): holds the keys in a separate OS account
```

Your secrets stay in the vault you already use. Keylatch reads a secret when a request needs it, and gives the process you run something that is not the secret.

## Connections and templates

A **connection** is a stored credential for a provider, plus the rules that decide where it may be sent. You add one with `keylatch connection add`; the value goes to your vault, or the connection holds a reference to an item that is already there ([Connections](../get-started/connections.md)). A **provider template** describes a provider: the hosts it may be sent to, how the credential is injected, the actions it offers and the mode it prefers. Templates outside the live-proven set are labelled `community` ([Provider catalog](../providers/index.md)).

## Modes

`keylatch run <connection> -- <command>` starts the command with one of five modes, which decide what the process holds. The template picks the mode, and `--runtime` overrides it.

| Mode | The process you run holds |
|---|---|
| `gateway` | A gateway URL and a short-lived session token |
| `placeholder` | A placeholder, swapped for the real value on the way to the provider's own hosts |
| `adapter` | A local endpoint or helper; no credential |
| `minted` | A placeholder for a short-lived, scoped credential that `keylatchd` mints |
| `contained` | Placeholders inside a sandbox; the real value appears only on the wire to the bound hosts |

See [Modes](../runtime-modes.md).

## The gateway and session tokens

`keylatch gateway up` starts a local gateway on `127.0.0.1:7878`. It holds the vault connection, checks each request against policy, and sends the real key only to the provider it belongs to. A process that calls it presents a **session token**: a short-lived token, scoped to the capabilities you allow, that expires and can be revoked. `keylatch run` creates one for the child automatically, and `keylatch gateway token create` creates one for an agent that you start yourself. The key never returns to the agent, the UI, an MCP response, the logs or the child's environment.

## Policy

A default-deny policy decides which caller may use which connection and mode. Callers are classified as human, agent, service, host or machine; a caller that cannot be proven human gets agent rules, and a change to policy needs a person at a terminal. `keylatch policy` manages it, and `keylatch policy explain <connection>` says why a request is allowed or refused. See [Policy](../policy.md) and [Classification](../security/classification.md).

## Audit

Every use of a credential is recorded in a hash-chained log, without the value. If the log cannot record, credential requests are refused. See [Audit log](../reference/audit-log.md).

## In-user mode and the system broker

Without the broker, Keylatch runs in your account: the vault's key, the signing key and the audit log are files you own. That makes a leak harder, not impossible, because a process running as you can read them. With the [system broker](../guides/broker.md), a service under its own operating system account holds the keys, the secret store, the policy and the audit log, verifies presence itself, and serves each user from a partition of its own. [Residual risk](../security/residual-risk.md) says what each leaves open.

## What Keylatch stores itself

`keylatch doctor --paths` prints the locations. In the configuration directory:

- the vault key hierarchy: a keyring that wraps the keys, and the key that unlocks it, which lives in the OS keystore or under a passphrase when none is available;
- the gateway signing key that signs session tokens;
- `config.json`, the policy files, the audit log and its salt, and the approval records;
- the access credential for your vault when it needs one, such as a Bitwarden API key or a 1Password service-account token, wrapped by the key above.

None of these is a provider key. `keylatch config backup` saves the configuration without a secret value ([Backup](../backup.md)). The `file` vault, which stores secrets as encrypted files on disk, is not recommended and is not offered by `keylatch setup`. [Privacy](../privacy.md) lists what stays on your machine and what goes to providers and vaults.
