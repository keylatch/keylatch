---
title: Other tools
description: Mark any tool's processes as an agent session, and run it through Keylatch.
---

# Other tools

A tool without its own page in [Agents](index.md) can still run under Keylatch. Two things are needed: Keylatch must know the tool's processes are an agent session, and the tool must get its credentials through `keylatch run`.

## Mark the session

Set `KEYLATCH_AGENT_SESSION=1` in the environment the tool runs in:

```bash
export KEYLATCH_AGENT_SESSION=1
```

Any value other than empty or `0` counts. `CREDENTIALS_LLM_SESSION` is accepted as an older name for the same label. Keylatch then treats the shell and the processes below it as an agent session: `keylatch run` is checked against the connection's agent policy, `keylatch ui` is limited to status, and no command prints a credential value.

A label you set yourself is a convenience, not a security boundary: the tool can unset it. To start a tool as a registered agent session that every process below it inherits, use `keylatch run --agent <name>`, which works for the harnesses listed in the [agents overview](index.md).

## Signals Keylatch reads

Keylatch recognizes these variables, which the harness sets in the shells it starts:

| Variable | Harness |
|----------|---------|
| `CLAUDECODE`, `CLAUDE_CODE_ENTRYPOINT` | Claude Code |
| `CODEX_SANDBOX`, `CODEX_SANDBOX_NETWORK_DISABLED` | Codex CLI |
| `CURSOR_AGENT`, `CURSOR_TRACE_ID` | Cursor |
| `GEMINI_CLI` | Gemini CLI |
| `OPENCODE` | OpenCode |
| `KEYLATCH_AGENT_SESSION`, `CREDENTIALS_LLM_SESSION` | Any tool, set by hand |

Aider, Goose, Copilot CLI, Antigravity and Windsurf set no variable that Keylatch reads; it recognizes them by the process in a command's ancestry, or by `keylatch run --agent`.

## Run the tool

Store the credential once, then wrap the tool:

```bash
keylatch connection add openrouter
keylatch run --clean-env --runtime gateway openrouter -- my-ai-tool
```

The tool receives a gateway URL and a short-lived session token, not the provider key. See [Gateway mode](../modes/gateway.md).

## Check detection from a script

```bash
keylatch doctor --category environment --json
```

The `llm.session` check reports whether a session was detected. [`detect_session.sh`](../integrations/examples/agents/detect_session.sh) is a complete example that picks a label for a shell from the signals above.

## Add a guard

The guard the supported harnesses call, `keylatch guard hook --harness <id>`, exists for the harnesses in the [agents overview](index.md). For a tool that is not listed and has a pre-command hook, judge `keylatch run` commands with [host guards](host-guards.md), which use `keylatch policy explain --json`.
