---
title: Agents
description: Set up Claude Code, Codex, Cursor and other agent harnesses so they get credentials only through Keylatch.
---

# Agents

`keylatch setup agent <harness>` wires a harness to Keylatch. It writes three things into the harness's own configuration by structured merge: the guard hook, the MCP server and a rules block that tells the agent to use `keylatch run` and never to ask for keys. Every other key, hook and comment stays, and each file is saved as `<name>.keylatch.bak` first.

```bash
keylatch setup agent claude-code --dry-run
keylatch setup agent claude-code
keylatch setup agent --all
keylatch doctor --agents
```

`--dry-run` prints the diff and writes nothing, `--upgrade` refreshes installed entries (new binary path, matcher and timeout), `--all` installs every harness found on this machine, `--project` writes the current project's files instead of the user's, `--guard`, `--mcp` and `--rules` pick parts, and `--remove` undoes the install. `keylatch doctor --agents` reports what is in place.

## Start the harness through Keylatch

After the install, `setup agent` offers to start the harness through `keylatch run --agent`, so typing its name (for example `claude`) always starts a registered agent session in which every process the harness starts is classified as an agent. It offers a shell alias for bash, zsh, fish or the PowerShell profile, or a wrapper script on `PATH`. You see the diff first and can decline. The harness's absolute path is recorded, so the wrapper never finds itself. `--remove` takes the alias or wrapper out again.

```bash
keylatch run --agent claude-code -- --resume
```

## Supported harnesses

| Harness | Support level | Hook | Page |
|---------|---------------|------|------|
| Claude Code | guard plus detection | `PreToolUse` in `settings.json` | [claude-code](claude-code.md) |
| Codex CLI | guard plus detection | `PreToolUse` in `hooks.json` | [codex](codex.md) |
| Cursor | guard plus detection | `beforeShellExecution`, `beforeReadFile`, `beforeMCPExecution` in `hooks.json` | [cursor](cursor.md) |
| Gemini CLI | guard plus detection | `BeforeTool` in `settings.json` | [gemini-cli](gemini-cli.md) |
| OpenCode | guard plus detection | `tool.execute.before` plugin | [opencode](opencode.md) |
| GitHub Copilot CLI | guard plus detection | `preToolUse` in `hooks/keylatch-guard.json` | [copilot-cli](copilot-cli.md) |
| Antigravity | guard plus detection | `PreToolUse` in `config/hooks.json` | [antigravity](antigravity.md) |
| Windsurf | guard plus detection | `pre_run_command` and others in `hooks.json` | [windsurf](windsurf.md) |
| Aider | launch only | none | [aider](aider.md) |
| Goose | launch only | none | [goose](goose.md) |

**Guard plus detection** installs a hook that runs the Keylatch guard and recognizes the harness's sessions. **Launch only** starts the harness through `keylatch run --agent` and edits none of its files. Any other tool: see [other tools](other-tools.md). To let a hook of your own judge `keylatch run` commands, see [host guards](host-guards.md).

Every hook runs `keylatch guard hook --harness <id>`, which reads the harness's own payload and answers in its deny contract. A hook is one layer: a harness can bypass or lack hooks, and detection is a label, not a boundary. The [system broker](../guides/broker.md) and the [modes](../runtime-modes.md) hold the line for a process that ignores its hook.

## Format drift

The file formats come from vendor documentation. A nightly workflow installs the latest published Claude Code, Codex, Gemini CLI and OpenCode, runs `keylatch setup agent --dry-run` against them and opens an issue when a harness stops accepting the generated configuration. `keylatch doctor --agents` reports the drift state as `unknown` when there is no evidence for a harness. The results are historical for the recorded version and commit, not certification of your local installation or IDE sandbox.
