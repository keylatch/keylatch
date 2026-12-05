---
title: Container + CLI
description: Run the keylatch gateway in Docker against the Bitwarden or 1Password vault you already use.
---

# Container + CLI

The gateway runs in a container next to your vault, and agents in other containers call it with short-lived session tokens, never your keys.

The full walkthrough is in [Run the gateway in Docker](guides/docker.md). It covers one `docker run` path and one Compose path, the vault login from a secret file, connecting a provider, issuing tokens, the health check, tags and upgrades, and troubleshooting.

- [Bitwarden](guides/docker.md#bitwarden)
- [1Password](guides/docker.md#1password)
- [Health check](guides/docker.md#3-check-that-the-gateway-is-healthy)
- [Tags and upgrades](guides/docker.md#tags-and-upgrades)
