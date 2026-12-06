---
title: Keylatch
description: Keylatch keeps your API keys and tokens in the vault you already use and gives AI agents and scripts short-lived access through a local gateway.
---

# Keylatch

Keylatch keeps your API keys and tokens in the vault you already use and gives AI agents and scripts short-lived access through a local gateway, so the processes you run do not hold your keys.

> **0.1.0 is a public testing release.** 0.1.0 was reviewed by an automated security audit (an AI security-auditor agent), not by an independent security firm. Read [Known limitations](known-limitations.md) before you rely on it.

## How it fits together

```text
Agent or script
  keylatch run
    -> gateway on 127.0.0.1:7878, or a placeholder, a local endpoint, a minted credential
      -> provider API
Your vault: OS keychain, 1Password or Bitwarden
Policy and audit log
System broker (optional): keeps the keys in a separate OS account
```

- **Vault.** A connection points at an item in your vault, or Keylatch stores the key there for you. The value is read when a request needs it, never copied into the agent's environment.
- **Gateway.** `keylatch gateway up` starts a local gateway. It holds the vault connection, checks each request, and sends the real key only to the provider it belongs to. Agents get a short-lived session token and the gateway URL.
- **Modes.** The five [modes](runtime-modes.md) decide what a process holds: a gateway token, a placeholder, a local endpoint, a minted credential or, in a sandbox, placeholders only.
- **Policy.** A default-deny policy decides which callers may use which connection and mode.
- **Audit.** A hash-chained log records every use without the value. If it cannot record, the request is refused.
- **System broker.** With the [broker](guides/broker.md) the keys, the policy and the audit log belong to a separate OS account that a process running as you cannot read. Without it, Keylatch makes a leak harder, not impossible. [Residual risk](security/residual-risk.md) says what each leaves open.

## Choose a path

| Path | Use it for |
|------|------------|
| CLI | One machine and a terminal |
| CLI with the Docker gateway | Servers, VMs, and agents in other containers |
| Desktop app with the CLI | A window for setup, connections, tokens and approvals |

[Installation](installation.md) has the commands for each. Then run `keylatch setup`, described in the [onboarding guide](get-started/onboarding.md).

## Where to go next

| I want to | Page |
|---|---|
| Install and set up | [Installation](installation.md), [Onboarding](get-started/onboarding.md) |
| Connect a provider or my own service | [Connections](get-started/connections.md), [Provider catalog](providers/index.md) |
| Understand how it works | [How Keylatch works](concepts/how-it-works.md), [Modes](runtime-modes.md) |
| Pick a vault | [Choosing a vault](vaults/index.md) |
| Protect an agent | [Agents](harnesses/index.md), [Policy](policy.md) |
| Run scripts and CI | [Scripts](guides/scripts.md), [CI](guides/ci.md) |
| Run it on a server | [Docker](guides/docker.md), [Gateway service](gateway-service.md), [Service credentials](guides/service-credentials.md) |
| Review the security | [Security](security.md), [Threat model](security/threat-model.md), [Residual risk](security/residual-risk.md) |
| Look something up | [CLI reference](cli-reference.md), [Configuration](configuration.md), [Environment variables](cli/environment.md) |
| Fix a problem | [Troubleshooting](troubleshooting.md), [FAQ](faq.md) |
