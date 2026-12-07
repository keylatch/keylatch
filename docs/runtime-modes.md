---
title: Modes
description: The five ways a credential reaches the process you run, how the template picks one, and how to see why a mode is unavailable.
---

# Modes

Keylatch has five modes, which decide how a credential reaches a process. The provider template picks the mode, and `--runtime <mode>` on `keylatch run` overrides it. A name that is not a mode fails with `unknown runtime mode`.

## The modes

| Mode | Status | Description |
|------|--------|-------------|
| `gateway` | Supported | The default for API-key HTTP services. The child gets a session token and `KEYLATCH_GATEWAY_URL`, and for OpenAI, Anthropic, OpenRouter and custom connections the SDK base URL and key variable too. Requires `keylatch gateway up`. See [Gateway](modes/gateway.md). |
| `placeholder` | Supported | The child gets a worthless placeholder and `HTTPS_PROXY`; the daemon's session proxy swaps in the real value only toward the hosts the template binds. Chosen automatically when the template declares host-bound slots and a daemon or the broker serves it. See [Placeholder](modes/placeholder.md). |
| `adapter` | Supported | The child talks to a protocol adapter or credential helper (Postgres, MySQL, Redis, git credential, docker credential) and the daemon authenticates upstream. See [Adapter](modes/adapter.md). |
| `minted` | Unavailable | Not served on its own. Minted credentials (GitHub App, Google Cloud, Azure, OAuth refresh) are delivered through placeholder sessions: `keylatchd` mints and renews the token and the command holds a placeholder. `--runtime minted` serves no connection. See [Minted](modes/minted.md). |
| `contained` | Supported | The daemon runs the command in a Keylatch sandbox that holds placeholders, and its egress side substitutes the real value toward the bound hosts. A last resort, only with `--runtime contained`, under policy and approval; never selected automatically. See [Contained](modes/contained.md). |

`gateway` is supported on Linux, macOS and Windows. `placeholder` and `contained` are supported on all three, each proven by an escape suite on that host: Linux (namespaces, Landlock, seccomp), macOS (Seatbelt) and Windows (AppContainer and a job object). On macOS and Windows the `placeholder` mode does not put the child in a sandbox: the child can reach the network directly, but holds only placeholders. The support manifest is the single source for which modes are enabled; `keylatch policy explain` reports it for a connection, and [Support](reference/support.md) says what the statuses mean.

## What the process you run holds

| Mode | Holds |
|---|---|
| **gateway** | A gateway URL and a short-lived session token |
| **placeholder** | Placeholders that are swapped for the real value on the way to the provider's own hosts |
| **adapter** | A local endpoint or helper; no credential |
| **minted** | A placeholder for a short-lived, scoped token that `keylatchd` mints and revokes or lets expire |
| **contained** | Placeholders inside a sandbox; the real value appears only on the wire to the bound hosts |

## How the mode is picked

One selector picks the mode when `--runtime` names none, for `keylatch run` and for `keylatchd` alike: `placeholder` when the template prefers it or declares host-bound slots and the process serves placeholders; `adapter` when the template binds a protocol adapter and no slots and the process serves adapters; `gateway` otherwise. A template that lists no preference falls back to `gateway`. A template whose credential is minted prefers `placeholder`, so it is served by the daemon. A template whose `unavailable` field is set is refused with its reason: Dropbox and Google Workspace declare no actions or slots, so no mode can serve them, and AWS and HashiCorp Vault cannot be served on placeholders.

## Service credentials

`--runtime service` appears in the examples for long-running services. It is the broker-only runtime that hands a registered service its credential (see [Service credentials](guides/service-credentials.md)); it is not a sixth mode you choose for a command.

## Agent sessions

When Keylatch detects an agent session (`CLAUDECODE=1`, `CODEX_SANDBOX` set, a harness among the process's ancestors, a session ticket, or `KEYLATCH_AGENT_SESSION=1`), the `gateway`, `placeholder` and `adapter` modes stay available, and `minted` and `contained` follow the connection's policy. No command prints a stored credential value. Detection is a label, not a security boundary; see [Security](security.md) and [Classification](security/classification.md).

## Credential storage path

Credentials are stored at a four-segment path in the vault: `<namespace>/<category>/<provider>/<field>`, for example `default/ai/openrouter/api_key`. The format is the same for every vault, CLI command and gateway lookup.

## Remote MCP servers (Preview)

This command is Preview: it is covered by local protocol tests and has not been verified against live MCP services.

`keylatch mcp proxy <connection> --url <remote MCP URL>` is an MCP stdio server that forwards to a remote Streamable HTTP MCP server and adds the connection's token as the header its slot names, so the agent's MCP configuration holds a connection name and a URL and no token:

```json
{"mcpServers": {"remote": {"command": "keylatch", "args": ["mcp", "proxy", "remote-mcp", "--url", "https://mcp.example.com/mcp"]}}}
```

The URL must be https on a host the connection's header slot is bound to; redirects are not followed. The connection's policy is checked before the first request, every request is audited as a `call` event named `mcp.<method>`, and an answer that repeats the token is redacted.

## Diagnosing mode availability

```bash
keylatch policy explain openrouter
keylatch policy explain openrouter --json
```

The report says, for each mode, whether the provider supports it and whether it is available given the current state (for example, whether the gateway is running).
