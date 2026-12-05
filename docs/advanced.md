---
title: Advanced
description: Run modes, the broker, CI, service and machine credentials, key operations and MCP, and which credential reaches the process in each.
---

# Advanced

The three install paths in the [quickstart](quickstart.md) cover the common case. These pages cover the rest. The second column says which credential reaches the process that does the work.

| Feature | Credential that reaches the process | Read |
|---------|-------------------------------------|------|
| Run modes | Depends on the mode: a session token (`gateway`), a placeholder (`placeholder`), a local endpoint or helper (`adapter`), a placeholder for a minted credential (`minted` credentials are served through `placeholder`) or a placeholder in a sandbox (`contained`) | [Runtime modes](runtime-modes.md), `keylatch help modes` |
| Minted credentials | A short-lived token limited to one scope, held by keylatchd; the command holds a placeholder | [Runtime modes](runtime-modes.md) |
| GitHub through the proxy | A gateway session token; the GitHub installation token stays on the host | [Give a VM agent GitHub access](guides/vm-github-access.md), [Proxy](proxy.md) |
| Broker | Capabilities only; the keys stay under the broker's OS user | [The Linux broker](guides/broker-linux.md), [The macOS and Windows broker](guides/broker-macos-windows.md) |
| CI | None held by the job: its CI identity token is verified, and the job is limited to the connections its trust entry lists | [CI workload identity](guides/ci-workload-identity.md), [CI integration](integrations/ci.md) |
| Service credentials | The enrolled systemd unit gets its connection; nothing else does | [Service credentials for systemd units](guides/service-credentials-systemd.md), [Gateway as a service](gateway-service.md) |
| Machine credentials | None: a remote guest calls through the broker over mutual TLS | [Machine credentials for remote guests](guides/machine-credentials.md) |
| Key operations | None: they rotate keylatch's own keys | [The Linux broker](guides/broker-linux.md#rotate), [Backup](backup.md) |
| MCP | A bound bearer or OAuth token injected for a remote MCP server | [Remote MCP servers](runtime-modes.md#remote-mcp-servers) |
| Secure agent setup | A session token and the gateway URL | [Secure agent setup](guides/secure-agent-setup.md) |

[Security](security.md) and the [threat model](security/threat-model.md) state what each mode protects.
