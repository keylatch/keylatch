---
title: Claude Code
harness: claude-code
---

# Claude Code

Support level: guard plus detection

```sh
keylatch setup agent claude-code
```

| What | Where |
|------|-------|
| Hook (`PreToolUse`) | `~/.claude/settings.json` (a project's own: `.claude/settings.json`) |
| MCP server | `~/.claude.json`; inside `$CLAUDE_CONFIG_DIR` when that is set |
| Rules block | `~/.claude/CLAUDE.md` (a project's own: `CLAUDE.md`) |

The hook runs `keylatch guard hook --harness claude-code` for every tool call. It denies a read of a credential location, a secret-manager call, an environment dump and a change to the harness's own settings, with exit status 2 and `hookSpecificOutput.permissionDecision`. A guard that cannot parse its input denies.

`--config-dir <dir>` installs into further Claude Code configuration directories. `--upgrade` rewrites an installed entry (new binary path, matcher, timeout) and replaces the shell-script guard of earlier releases. Every file is saved as `<name>.keylatch.bak` first.

For the `Bash` tool the guard parses the command into a syntax tree and judges commands, not substrings. Wrappers such as `bash -c`, `eval`, `sudo`, `env`, `xargs` and `exec` are unwrapped and the command inside is judged, and a command it cannot parse is denied. For file tools (`Read`, `Grep`, `Glob`, `Edit`, `Write` and the notebook tools) it checks the path after normalising it and resolving symlinks.

| Denied | Examples |
|--------|----------|
| Keylatch state | anything under the config, vault, audit, policy and session directories |
| Credential stores | `~/.ssh`, `~/.aws`, `~/.gnupg`, `~/.kube`, `~/.config/gcloud`, `~/.docker/config.json`, `~/.netrc`, `~/.npmrc`, `~/.git-credentials` |
| `.env` files | `cat .env`, `source .env` (`.env.example`, `.env.sample` and `.env.template` are allowed) |
| Secret-manager reads | `op read`, `bw get`, `vault kv get`, `aws secretsmanager get-secret-value`, `gh auth token`, `security find-generic-password`, `keylatch config backup` |
| Environment and history dumps | bare `env` or `printenv`, `set`, `export -p`, `history`, a read of `/proc/*/environ` |
| Changes to the guard | writes to Claude Code's settings and hook files, and to the Keylatch binary |

The guard runs as the agent's user. It stops the common ways an agent reads secrets; it does not stop an agent that edits its own settings by other means. The boundary is the [system broker](../guides/broker.md).

## Never exclude keylatch from the sandbox

Claude Code's sandbox can exempt commands through `sandbox.excludedCommands`. Do not list `keylatch` there, in user, project or local settings, and set `allowUnsandboxedCommands: false`. A command in `excludedCommands` runs outside the sandbox, and so does everything it launches: with `keylatch run:*` excluded, `keylatch run <connection> -- pnpm test` starts `pnpm test` and every build script and `postinstall` hook it triggers with no filesystem or network limits from the host sandbox.

`keylatch doctor` reads the managed, user, project and local settings and the check `host.sandbox.keylatch_excluded` fails for `run`, for unknown subcommands and for the patterns that can reach them (`keylatch`, `keylatch:*`, `keylatch run:*`, `keylatch run --agent:*`, wildcards in the subcommand, quoted or absolute paths). Agents can use `keylatch run --action`, which has no child process, or policy-approved `keylatch run` inside the host sandbox. `keylatch doctor --agents` reports the state.

Use `keylatch setup agent claude-code --sandbox --dry-run` to preview the sandbox changes, then omit `--dry-run` to apply them. This component enables the sandbox and filesystem isolation, removes Keylatch exclusions, disables unsandboxed fallback, denies reads of Keylatch state and OS keyrings, and adds daemon sockets. It is separate from the default guard/MCP/rules installation. On Linux, [the host runtime cannot filter Unix sockets by path](https://github.com/anthropics/sandbox-runtime#network-configuration), so this enables `allowAllUnixSockets`; macOS uses the individual socket list. Uninstalling `--sandbox` removes the Keylatch socket entries and turns the Linux broad socket allowance off, but retains the state read denies and disabled unsandboxed fallback.

Register a remote bearer-authenticated server with `keylatch setup agent claude-code --mcp --mcp-proxy remote-docs=https://mcp.example.com/mcp`. The configuration stores no credential. For OAuth, configure the server command with the `mcp proxy --oauth` options in the [CLI reference](../cli-reference.md#keylatch-mcp-proxy).

The `EXCLUSIONS` column in `doctor --agents` checks exclusions: `ok` means no matching exclusions were found, `excluded` names them, and `unknown` means some settings could not be read. `CONFIGURED SANDBOX` reports explicit saved `enabled` values; missing, unreadable or conflicting settings produce `unknown`. JSON includes each settings path and SHA-256 digest. Saved settings do not certify activation in a running session.

Run `keylatch doctor --agent-socket-probe --json` through Claude Code's normal shell tool to check peer-validated daemon socket reachability from that process. The report identifies its source, observed harness signals and saved settings; sandbox enforcement and runtime version remain `unknown` because environment signals cannot prove them. Running this command in an ordinary terminal tests only that terminal's access. It launches no harness and retrieves no credentials.

Detection: `CLAUDECODE`, `CLAUDE_CODE_ENTRYPOINT`, and the `claude` process in a command's ancestry.

Formats last checked against: vendor documentation of 2026-10-09; the nightly drift workflow re-checks them against the published release.
