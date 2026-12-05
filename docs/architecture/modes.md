---
title: Runtime Modes — Deep Explainer
---

# Runtime Modes

## 1. Overview

Keylatch has five runtime modes: `gateway`, `placeholder`, `adapter`, `minted` and `contained`. They control how credentials travel from the encrypted vault to the subprocess that needs them. The provider template picks the mode and `--runtime` overrides it. Multiple modes exist because different contexts have different threat models: a local development script, an LLM agent session, and a CI pipeline each require different guarantees.

The modes from the strongest isolation to the weakest:

```
gateway       (the gateway mediates every request; the child holds a session token)
placeholder   (the child holds placeholders keylatchd swaps toward the connection's own hosts)
adapter       (a protocol adapter or credential helper authenticates for the child)
minted        (not served on its own: minted credentials reach the command through placeholder sessions)
contained     (placeholders inside a sandbox Keylatch builds; only on request)
```

The modes that hand the child a token or a placeholder are permitted in LLM sessions. Minted credentials are delivered through placeholder sessions, so the command holds a placeholder; a connection's mint policy still refuses agent sessions for Google Cloud, Azure and OAuth refresh. `contained` needs a policy that lists it and an approval. Raw stored credential values are never returned to the agent process in any mode. No command prints a stored credential value.

The runtime a request runs under is the one name that policy, the control socket, the audit log and `keylatch policy explain` all use.

---

## 2. Mode-by-mode reference

### `gateway`

**What it does:** Routes credential injection through the local Keylatch gateway (`127.0.0.1:7878`). The subprocess receives a short-lived Keylatch session token and a gateway URL — not the raw provider key. The gateway validates actor, capability, and TTL, then forwards the request to the upstream provider with the real credential injected internally.

When the provider template declares SDK routes (`runtime_support.sdk_routes`, or a gateway action with an `sdk_path`), the child also gets the SDK's base URL variable (`OPENAI_BASE_URL` and the like) pointing at the provider's mount point on the gateway, and the provider key variables carry the session token. An unmodified SDK then works without changes.

**When to use:** Default for API-key HTTP services and for LLM agent workflows. Provides the strongest isolation: the raw key never reaches the agent process environment.

**Required:** Gateway must be running (`keylatch gateway up`).

**Security invariants:**
- Raw credential value never enters the subprocess environment.
- Every request is audited with actor + capability + TTL.
- The gateway enforces the `authBlockerMiddleware`, `hostOverrideBlockerMiddleware`, and `SSRFGate` on all proxy routes.
- Session tokens expire; unlimited-use tokens (`--max-uses=0`) are rejected in LLM sessions.
- The session token never reaches the upstream, in any header.

**Receipt shape:**
```json
{
  "mode": "gateway",
  "provider": "openrouter",
  "actor": "claude-code",
  "token_id": "tok_abc123",
  "ttl_seconds": 3600,
  "exit_code": 0
}
```

---

### `placeholder`

**What it does:** The child gets a worthless placeholder and `HTTPS_PROXY`. keylatchd's session proxy, with a per-session CA, swaps in the real value only toward the hosts and slots the template binds. See [placeholder substitution](../placeholder-substitution.md).

**When to use:** Tools with no base-URL setting: git over https, `gh`, npm, pip, cargo, docker. A template with host-bound `slots:` selects it automatically when a daemon or the broker serves it. `gateway up --proxy-listen` is the network form of the same runtime for a machine that reaches a remote gateway ([the proxy guide](../proxy.md)).

**Required:** keylatchd (or the system broker) running.

---

### `adapter`

**What it does:** A protocol adapter or credential helper authenticates for the child: the child talks to a loopback endpoint (Postgres, MySQL, Redis) or a helper program (git credential, ssh-agent, docker credential), and keylatchd authenticates upstream. See [protocol adapters](../protocol-adapters.md).

**When to use:** Non-HTTP protocols and credential helpers. Select it with `--runtime adapter`; a template whose only binding is an adapter selects it automatically.

**Required:** keylatchd (or the system broker) running.

---

### `minted`

**What it does:** Serves no connection on its own. A connection whose credential Keylatch mints (GitHub App, Google Cloud, Azure, OAuth refresh) is served through a placeholder session: keylatchd mints and renews the token, and the command holds a placeholder. `--runtime minted` is refused for these connections with a message that points to the daemon. AWS and HashiCorp Vault are listed and unavailable.

**When to use:** Run the connection as usual with `keylatchd serve` running. See [Minted credentials through placeholders](../runtime-modes.md#minted-credentials-through-placeholders).

**Required:** keylatchd running and an operator `mint` policy for the connection.

**Security invariants:**
- The command never holds the real token or the stored root credential.
- The token is swapped in only toward the connection's bound hosts.
- Every mint writes an audit event with `runtime: placeholder` and no credential.

---

### `contained`

**What it does:** The daemon runs the command in a Keylatch sandbox that holds placeholders, with no way out except through the daemon's egress proxy, which substitutes the real value only toward the hosts the connection binds. See [the contained runtime](../contained-runtime.md).

**When to use:** When the command must not reach the network, the host's files or other processes except as the sandbox allows. A tool that needs the real value in its own process (request signing, certificate pinning) is refused, because the child never holds it. It is never selected automatically; ask for it with `--runtime contained`. The connection's policy must list it, and an agent or host caller needs an approval unless a command rule pins the exact command.

**Required:** keylatchd with a sandbox launcher; supported on Linux, macOS and Windows, each proven by an escape suite.

---

## 3. LLM session restrictions

When Keylatch detects an active LLM session (via `CLAUDECODE`, `CLAUDE_CODE_ENTRYPOINT`, `CODEX_SANDBOX`, `CODEX_SANDBOX_NETWORK_DISABLED`, `CURSOR_AGENT`, `CURSOR_TRACE_ID`, `GEMINI_CLI`, `OPENCODE`, or the manual `CREDENTIALS_LLM_SESSION` flag), it enforces the following policy:

| Mode | No LLM session | LLM session |
|------|:--------------:|:-----------:|
| `gateway` | allowed | allowed |
| `placeholder` | allowed | allowed |
| `adapter` | allowed | allowed |
| `minted` | served as a placeholder session | refused by the mint policy for Google Cloud, Azure and OAuth refresh |
| `contained` | policy and approval | policy and approval |

**What gets blocked vs allowed:**

- `keylatch run` — allowed for `gateway`, `placeholder` and `adapter` in LLM sessions; minted credentials follow the mint policy and `contained` the connection's policy and approval
- `keylatch ui` — scope locked to `status-only` (read-only); cannot approve/deny from UI in session
- `keylatch gateway token create --max-uses=0` — rejected; unlimited tokens are blocked in sessions

**How the guard detects LLM sessions:**

The guard calls `llmcontext.IsLLMSession(env)`, which checks for any of:
- `CLAUDECODE` or `CLAUDE_CODE_ENTRYPOINT` (Claude Code)
- `CODEX_SANDBOX` or `CODEX_SANDBOX_NETWORK_DISABLED` (Codex CLI)
- `GEMINI_CLI` (Gemini CLI)
- `OPENCODE` (OpenCode)
- `CURSOR_AGENT` or `CURSOR_TRACE_ID` (Cursor)
- `CREDENTIALS_LLM_SESSION` set to anything but `0` (manual flag)
- legacy aliases `CLAUDE_CODE`, `CODEX_ENV`, `CURSOR_SESSION`, `AIDER_SESSION`, `GEMINI_SESSION`, `OPENCODE_SESSION`

Any non-empty value triggers full session restrictions. The agent controls these variables, so detection is a convenience, not a security boundary.

---

## 4. Mode selection guide

One selector, `internal/runtime/select.go`, picks the mode when `--runtime` names none, for the command line and for keylatchd alike:

1. `placeholder` when the template prefers it, or declares host-bound slots and the process serves placeholders (keylatchd or the broker). A template whose fields are minted is minted inside that session.
2. `adapter` when the template binds a protocol adapter and no slots, and the process serves adapters.
3. `gateway` otherwise.

`contained` is never selected on its own.

```
Am I in an LLM agent session?
  Yes → Does the provider template list gateway?
          Yes → use gateway (default)
          No  → ask the owner for a placeholder session (keylatch run --runtime placeholder)

  No → Do I want the strongest isolation anyway?
         Yes → gateway
         No  → Is the gateway running?
                 Yes → gateway
                 No  → placeholder, if keylatchd runs and the template mints (no gateway needed)
```

Quick reference:

| I want... | Use mode |
|-----------|----------|
| Best isolation for AI agent | `gateway` |
| An unmodified provider SDK | `gateway` (the template declares SDK routes) |
| A short-lived provider token, limited to one scope, that the command never holds | `placeholder` (a minting template) |
| Binary tool that hard-codes the endpoint but honours `HTTPS_PROXY` | `placeholder` (a template with host bindings) |
| A database or a credential helper | `adapter` |
| A command that must stay inside a sandbox | `contained` (explicit, with policy and approval) |
