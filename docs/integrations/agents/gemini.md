---
title: Gemini CLI Integration
description: Using Keylatch with the Gemini CLI agent — detection, BeforeTool hook, GOOGLE credentials.
---

# Gemini CLI Integration

Keylatch integrates with the Gemini CLI at two levels:

1. **Auto-detection** — Keylatch detects active Gemini CLI sessions via the `GEMINI_CLI` environment variable.
2. **BeforeTool hook** — `keylatch install-guard gemini` writes a `BeforeTool` hook to `~/.gemini/settings.json`.

## Quick start

```bash
# Install the Gemini exfiltration guard
keylatch install-guard gemini

# Verify
keylatch doctor
```

## Detection: `GEMINI_CLI`

Gemini CLI sets `GEMINI_CLI=1` in the commands its shell tool runs. Keylatch reads this and activates LLM-session mode automatically. The agent can unset these variables, so detection is a convenience, not a security boundary. In this mode:

- `keylatch get` — blocked, exit code 2 (SecurityBlock)
- `keylatch run` — allowed for all runtime modes
- Raw credentials are never returned to the Gemini CLI process

If your Gemini environment does not set `GEMINI_CLI` automatically, you can set the generic fallback:

```bash
export CREDENTIALS_LLM_SESSION=gemini
```

## Storing Gemini / Google AI Studio credentials

Store your Google AI Studio API key with Keylatch:

```bash
# Connect the Google AI Studio provider (creates a 'google-ai' connection)
keylatch connect google-ai
# Or if using the openrouter provider with Google models:
keylatch connect openrouter
```

## Running Gemini CLI with Keylatch

Use `keylatch run` to wrap Gemini CLI invocations in scripts that need additional API calls:

```bash
# Inject credentials into the subprocess environment
keylatch run --clean-env --runtime gateway_typed openrouter -- gemini-cli --model gemini-pro

# Run a script that calls Google AI Studio inside keylatch run
keylatch run --clean-env openrouter -- bash my-gemini-script.sh
```

## Hook mechanism

Gemini CLI reads hooks from the `hooks` object of `~/.gemini/settings.json` (or `~/.config/gemini/settings.json`), the project settings and the system settings. The installer merges a `BeforeTool` group:

```json
{
  "hooks": {
    "BeforeTool": [
      {
        "matcher": "run_shell_command|read_file|read_many_files",
        "hooks": [
          { "type": "command", "name": "keylatch-guard", "command": "~/.keylatch/hooks/block-keylatch-exfiltration.sh --harness gemini", "timeout": 10000 }
        ]
      }
    ]
  }
}
```

The hook receives `{"tool_name": "run_shell_command", "tool_input": {"command": "..."}}` on stdin. Stdout must contain only JSON: the guard prints `{"decision":"deny","reason":"..."}` and exits 2 to block, and `{"decision":"allow"}` to permit.

## Install

```bash
keylatch install-guard gemini
```

The guard script is written to `~/.keylatch/hooks/block-keylatch-exfiltration.sh`; one script serves every harness and `--harness <id>` selects the payload and deny contract.

## What it blocks

- `keylatch get` without `--masked`
- Secret-manager reads: `op read`, `op item get`, `bw get`, `bw list`, macOS `security find-generic-password` / `find-internet-password`
- `cat` of `.env` files and of `~/.keylatch/` state
- Environment dumps: `env`, `printenv`, including behind `bash -c`, `eval`, `sudo`, `xargs` and similar wrappers
- Environment managers: `direnv export`, `direnv dump`, `direnv exec <dir> env`, `mise env`, `mise exec -- env`, a bare `mise set`
- Shell history: `atuin search`, `atuin history ...`, and any access to `~/.*_history` or `~/.local/share/atuin`
- Direct reads of credential stores, by the agent's file-read tool or a shell reader (`cat`, `head`, `less`, `cp`, `grep`, ...): `~/.keylatch`, `~/.ssh`, `~/.aws`, `~/.gnupg`, `~/.local/share/atuin`, `~/.kube`, `~/.config/gcloud`, `~/.docker/config.json`, `~/.netrc`, `~/.config/gh/hosts.yml`, `~/.git-credentials`, `~/.npmrc`, `~/.pypirc`, `~/.azure`, `~/.terraform.d/credentials.tfrc.json`. A path that is, is inside, or contains one of these is denied. Tools that read their own config as child processes (`kubectl`, `gh`, `docker`, `npm`, ...) are unaffected; only direct reads by the agent are denied.

## Verifying detection

```bash
# Check that Keylatch can detect your Gemini session:
GEMINI_CLI=1 keylatch doctor --category environment
# Should show: [warn] llm.session: llm_session=true reasons=[GEMINI_CLI]
```

Status: the hook schemas and deny contracts above follow the vendors' published documentation and are exercised by fixture tests with real payload shapes. None of it has been run inside the real applications.

## Related

- [Gemini CLI harness reference](../../harnesses/gemini-cli.md) — installer details for `keylatch agent install gemini-cli`
- `contrib/agent-guards/gemini/README.md` — the guard script for Gemini CLI
- [Generic agent guide](generic.md) — universal detection recipe
- [Integration guides](../index.md) — integration guide index
