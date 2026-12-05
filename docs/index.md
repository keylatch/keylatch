---
title: Keylatch
description: Your secrets stay in the vault you already use, and agents get short-lived session tokens, never your keys.
---

# Keylatch

Your secrets stay in the vault you already use, such as 1Password or Bitwarden, and keylatch routes your agents through its local gateway to vault references, so agents and the processes they run get short-lived session tokens, never your keys. [What keylatch keeps](what-keylatch-keeps.md) lists what keylatch itself stores.

Start with [Which setup do I need?](which-setup.md), then follow the [quickstart](quickstart.md) for one of three install paths: [Container + CLI](guides/docker.md), CLI only, or the [browser UI](quickstart.md#app) described in [Desktop app](desktop-app.md).

## What keylatch does

```text
Vault (1Password, Bitwarden, HashiCorp Vault, AWS Secrets Manager, SOPS)
  -> keylatch core (policy + audit)
    -> keylatch run injects scoped values into a process
      -> (gateway modes) local gateway -> provider API
```

- **Vault references.** A connection points at an item in your vault, or keylatch stores the key there for you. The value is read when a request needs it, never copied into the agent's environment. Supported vaults are 1Password (`op`), Bitwarden (`bw`), HashiCorp Vault (`vault`), AWS Secrets Manager (`aws-sm`) and SOPS files (`sops`); `keylatch setup vault` lists every vault with its support tier.
- **Gateway.** `keylatch gateway up` starts a local gateway. It holds the vault connection, checks each request, and sends the real key only to the provider it belongs to.
- **Session tokens.** Agents and the processes they run get a short-lived token and the gateway URL, scoped to the capabilities you allow. Tokens expire and can be revoked.
- **Policy.** A default-deny policy decides which callers may use which connection and run mode. `keylatch policy` manages it.
- **Audit.** A tamper-evident, HMAC-chained log records every read, write and injection without the value. `keylatch audit tail` and `keylatch audit verify` read it.
- **Guard.** `keylatch setup agent` wires a pre-tool hook into agent harnesses that blocks credential-access patterns, and `keylatch doctor` reports what is protected and what is not. In-user mode is not a security boundary: [Security](security.md) and the [threat model](security/threat-model.md) state what each mode protects.

## Documentation

### Getting Started

| Page | Description |
|------|-------------|
| [Which setup do I need?](./which-setup.md) | Pick Container + CLI, CLI only or App, and a vault |
| [Installation](./installation.md) | The three install paths |
| [Quickstart](./quickstart.md) | Each path to an agent holding a session token |
| [What keylatch keeps](./what-keylatch-keeps.md) | What keylatch itself stores |
| [Advanced](./advanced.md) | Run modes, broker, CI, service and machine credentials, key operations, MCP |
| [CLI Reference](./cli-reference.md) | Every command, flag, and exit code |

### Configuration

| Page | Description |
|------|-------------|
| [Configuration](./configuration.md) | Full reference for `config.json` keys |
| [Compatibility](./compatibility.md) | Which versions work together, and what to do when they do not |
| [CLI Environment Variables](./cli/environment.md) | Every `KEYLATCH_*` variable — purpose, sensitivity, child-env policy |

### Runtime

| Page | Description |
|------|-------------|
| [Operating Modes](./operating-modes.md) | `standard`, `canary`, `custom` — controlling subsystems |
| [Proxy](./proxy.md) | CONNECT proxy for tools that only speak `HTTP_PROXY` |
| [Call](./call.md) | Dispatch single provider actions with `keylatch run --action` |
| [Scripting Guide](./scripting.md) | Python, Bash, and Node.js examples using `keylatch run` as a secure envelope |

### Security

| Page | Description |
|------|-------------|
| [Verifying Releases](./verifying-releases.md) | Cosign verification, SLSA provenance, SBOM |
| [Approval](./approval.md) | Pending approval requests: listing, approving and denying with `keylatch policy approvals` |
| [Recover the system broker](./guides/recovery.md) | A lost device root or a new machine: start again, re-enroll presence, re-adopt, and what is lost |
| [Architecture: Registry Signing](./architecture/registry-signing.md) | How provider templates are signed and verified |

### Architecture

| Page | Description |
|------|-------------|
| [Architecture: Audit Log](./architecture/audit-log.md) | HMAC-chained, tamper-evident audit log design |

### Integration Guides

How to integrate Keylatch with agents, languages, and CI systems. Start at the [Integration Guide index](./integrations/index.md).

| Page | Description |
|------|-------------|
| [Integration Guides](./integrations/index.md) | Quick-start matrix, flow diagram, links to all guides |
| [Shell (Bash/sh)](./integrations/shell.md) | `keylatch run` wrapper, inline capture, `.env` generation |
| [Python](./integrations/python.md) | `subprocess.run`, context manager |
| [Node.js / TypeScript](./integrations/node.md) | `execSync`, async exec, TypeScript types, `dotenv` interop |
| [CI (GitHub Actions / GitLab)](./integrations/ci.md) | File backend in CI, vault secrets, log masking |
| [Claude Code agent guide](./integrations/agents/claude-code.md) | Hooks, detection, `CREDENTIALS_LLM_SESSION` |
| [Cursor agent guide](./integrations/agents/cursor.md) | Auto-detection, PreToolUse hook |
| [Gemini CLI agent guide](./integrations/agents/gemini.md) | `GEMINI_CLI`, BeforeTool hook |
| [Generic agent guide](./integrations/agents/generic.md) | Universal recipe, detection heuristics |

### Integrations (platform)

| Page | Description |
|------|-------------|
| [Desktop App](./desktop-app.md) | The browser UI (`keylatch ui`) and the desktop shell around it: first-run wizard, connections, gateway and tokens |
| [Desktop Parity](./desktop-parity.md) | Feature parity matrix between CLI and desktop app |
| [Telemetry](./telemetry.md) | Keylatch sends no telemetry |
| [Experimental Features](./experimental.md) | Features behind the experimental gate |
