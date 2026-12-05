---
title: Process Isolation
description: How Keylatch isolates subprocess access to credentials.
---

# Process Isolation

Keylatch limits what a subprocess holds through gateway-based runtime modes rather than OS-level sandboxing. Credentials are not injected into the subprocess environment; agent processes receive short-lived session tokens. This runs as your user, so it is not a boundary against an agent that reads your files or processes directly.

## Gateway-based isolation

The three available runtime modes keep the raw credential value inside the `keylatchd` process:

| Mode | How isolation works |
|------|---------------------|
| `gateway` | Subprocess receives a scoped JWT; gateway forwards to upstream with real key injected server-side |
| `gateway` | Same as `gateway` with an OpenAI-compatible base URL |
| `minted` | Serves no connection on its own; minted credentials reach the subprocess as placeholders through the `placeholder` runtime |

In all modes, the subprocess never receives the raw provider API key.

## Recommended setup on all platforms

```bash
# Start the gateway
keylatch gateway up --detach

# Run with gateway (default, strongest isolation)
keylatch run openrouter -- my-command
```

## Never exclude keylatch from an agent sandbox

Agent harnesses such as Claude Code let you exempt commands from their sandbox. An exempted `keylatch run` launches its child process, and everything that child executes, outside the sandbox. Keep `keylatch` out of every exclusion list. `keylatch doctor` fails on the `host.sandbox.keylatch_excluded` check when Claude Code settings exclude it; see [Claude Code integration](../integrations/agents/claude-code.md#never-exclude-keylatch-from-the-sandbox) for the settings change.

## Diagnosing mode availability

```bash
keylatch policy explain openrouter
```

Reports which modes the provider template supports and which are available given the current system state (gateway running, and so on).
