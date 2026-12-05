---
title: Which setup do I need?
description: Choose between Container + CLI, CLI only and the browser UI, pick a vault, and find the Advanced pages.
---

# Which setup do I need?

Your secrets stay in the vault you already use, such as 1Password or Bitwarden, and keylatch routes your agents through its local gateway to vault references, so agents and the processes they run get short-lived session tokens, never your keys. [What keylatch keeps](what-keylatch-keeps.md) lists what keylatch itself stores.

All three paths give the same result: the gateway holds the vault connection, and the agent gets a session token. What the gateway does is described in [What keylatch does](index.md#what-keylatch-does).

## Pick a path

| Pick this | If | Start here |
|-----------|----|------------|
| Container + CLI | You run agents on servers or VMs, or many agents share one gateway | [Container + CLI](guides/docker.md) |
| CLI only | You have one machine and a terminal | [Quickstart](quickstart.md#cli-only) |
| App | You want a UI: the browser UI that `keylatch ui` opens, described in [Desktop app](desktop-app.md) | [Quickstart](quickstart.md#app) |

[Installation](installation.md) has the install steps for each path, and the [quickstart](quickstart.md) takes each one to an agent holding a session token.

## Choose a vault

- **A supported password manager or secret manager you already have.** Use it: 1Password (`op`), Bitwarden (`bw`, including Vaultwarden), HashiCorp Vault (`vault`), AWS Secrets Manager (`aws-sm`) or SOPS files (`sops`). `keylatch setup vault` lists the vaults with their support tier, and [Backends](backends/index.md) covers each one.
- **The OS keychain.** The macOS Keychain stays a key store for keylatch's own keys. It is deprecated as a vault, so do not pick it for secrets.
- **The `file` backend: not recommended.** keylatch itself holds the secrets, recovery and migration are unproven, and it opens only when you opt in. See [File backend](backends/file.md) and [What keylatch keeps](what-keylatch-keeps.md).

## Go further

- A VM agent that needs GitHub: [Give a VM agent GitHub access](guides/vm-github-access.md).
- CI jobs: [CI workload identity](guides/ci-workload-identity.md).
- Keys the agent's account cannot read: [The Linux broker](guides/broker-linux.md).
- Long-running services: [Service credentials for systemd units](guides/service-credentials-systemd.md) and [Gateway as a service](gateway-service.md).

The full list, with which credential reaches the process for each, is in [Advanced](advanced.md).
