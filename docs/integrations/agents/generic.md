---
title: Generic Agent Integration
description: Universal Keylatch integration recipe for any AI agent or coding tool.
---

# Generic Agent Integration

This guide provides a universal recipe for integrating Keylatch with any AI coding tool or agent that is not covered by a specific guide.

## The `CREDENTIALS_LLM_SESSION` signal

`CREDENTIALS_LLM_SESSION` is the generic LLM session signal that any tool can set to activate all Keylatch guards:

```bash
export CREDENTIALS_LLM_SESSION=my-agent-name
```

When this variable is non-empty, Keylatch activates LLM-session mode:

- `keylatch get` — blocked, exit code 2 (SecurityBlock)
- `keylatch run` — allowed for all runtime modes
- `keylatch ui` — scope locked to status-only
- Raw credentials are never returned to the process

## Detection signals

Keylatch checks the following environment variables to detect LLM sessions. The first non-empty value wins:

| Variable | Agent |
|----------|-------|
| `CLAUDECODE`, `CLAUDE_CODE_ENTRYPOINT` | Claude Code |
| `CODEX_SANDBOX`, `CODEX_SANDBOX_NETWORK_DISABLED` | OpenAI Codex CLI |
| `CURSOR_AGENT`, `CURSOR_TRACE_ID` | Cursor |
| `GEMINI_CLI` | Gemini CLI |
| `OPENCODE` | OpenCode |
| `CREDENTIALS_LLM_SESSION` | Any agent (generic fallback; Aider sets nothing, so use this) |
| `CLAUDE_CODE`, `CODEX_ENV`, `CURSOR_SESSION`, `AIDER_SESSION`, `GEMINI_SESSION`, `OPENCODE_SESSION` | Legacy aliases, set manually |

These variables are set by the agent harness in the agent's own environment. The agent can unset them, so detection is a convenience, not a security boundary.

## Fallback heuristics

If your agent does not set any of the above signals, you can detect and declare a session using environment inspection:

```bash
#!/usr/bin/env bash
# detect_agent_session.sh — heuristic agent detection
# Source this in your shell rc or project launch script.

# Known agent markers (files or env vars)
detect_agent() {
  # Check env vars first
  for var in CLAUDECODE CLAUDE_CODE_ENTRYPOINT CODEX_SANDBOX CODEX_SANDBOX_NETWORK_DISABLED CURSOR_AGENT CURSOR_TRACE_ID GEMINI_CLI OPENCODE; do
    if [[ -n "${!var:-}" ]]; then
      echo "${var}"
      return 0
    fi
  done

  # Check project-level agent config files
  local markers=(
    ".claude/settings.json"
    ".cursor/settings.json"
    "AGENTS.md"
    "CLAUDE.md"
    ".gemini/settings.json"
  )

  for marker in "${markers[@]}"; do
    if [[ -e "${marker}" ]]; then
      echo "file:${marker}"
      return 0
    fi
  done

  return 1
}

DETECTED_AGENT=$(detect_agent 2>/dev/null || true)

if [[ -n "${DETECTED_AGENT}" ]]; then
  # Activate Keylatch guards for the detected agent
  export CREDENTIALS_LLM_SESSION="${DETECTED_AGENT}"
  echo "Keylatch: LLM session detected (${DETECTED_AGENT})" >&2
fi
```

## Verifying detection from a script

```bash
# Check detection status
keylatch doctor --category environment --json | python3 -c "
import json, sys
doc = json.load(sys.stdin)
checks = {c['name']: c for c in doc.get('checks', [])}
llm = checks.get('llm.session', {})
print('LLM session detected:', llm.get('warn', False))
print('Detail:', llm.get('detail', 'n/a'))
"
```

## Example detection script

See [docs/integrations/examples/agents/detect_session.sh](../examples/agents/detect_session.sh) for a complete example.

## Integrating any tool

For any AI tool:

1. Set `CREDENTIALS_LLM_SESSION=<tool-name>` in the environment where the tool runs.
2. Store credentials with `keylatch connect <provider>`.
3. Wrap tool invocations with `keylatch run`:

```bash
# Generic pattern — works for any tool
keylatch run --clean-env --runtime gateway_typed <provider> -- my-ai-tool
```

4. Optionally install a guard script (if your tool supports pre-command hooks):

```bash
# The guard script exits non-zero on credential exfiltration patterns
~/.keylatch/hooks/block-keylatch-exfiltration.sh
```

## Related

- [docs/integrations/index.md](../index.md) — integration guide index
- [Harness installers](../../harnesses/index.md) — `keylatch agent install` reference for every agent
- [docs/integrations/agents/claude-code.md](claude-code.md) — Claude Code specifics
- [docs/integrations/agents/cursor.md](cursor.md) — Cursor specifics
- [docs/integrations/agents/gemini.md](gemini.md) — Gemini CLI specifics
