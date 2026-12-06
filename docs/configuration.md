---
title: Configuration
description: Full reference for config.json configuration keys.
---

# Configuration

Keylatch reads its configuration from `config.json` in the configuration
directory (or the path set by `KEYLATCH_CONFIG`). All keys are optional —
Keylatch applies safe defaults when a key is absent.

| Platform | Configuration directory |
|----------|-------------------------|
| Linux | `$XDG_CONFIG_HOME/keylatch`, else `~/.config/keylatch` |
| macOS, Windows | `~/.keylatch` (`%USERPROFILE%\.keylatch` on Windows) |

`KEYLATCH_CONFIG_DIR` overrides the directory on every platform. `keylatch doctor --paths`
prints the resolved locations.

## Key reference

| Key | Type | Default | Description |
|-----|------|---------|-------------|
| `backend` | string | none | The vault Keylatch reads from. Supported: `op`, `bw`, `keychain` (the OS keychain), `vault`, `aws-sm` and `sops`. Preview: `file` (not recommended: Keylatch holds the secrets). A vault that is not in this release is refused. See [Choosing a vault](vaults/index.md). |
| `mode` | string | `standard` | The canary setting: whether canary tokens are injected. One of `standard`, `canary`, `custom`. It is not one of the five [runtime modes](runtime-modes.md). See [The canary setting](#the-canary-setting). |
| `audit.enabled` | bool | `true` | Whether to write a tamper-evident audit log. Disabling is not recommended in production. |
| `audit.retain_days` | int | `365` | Number of days to retain rotated audit log files. Valid range: 1–3650. Rotated files older than this threshold are deleted by the retention sweep. `audit.retention_days` is the older name for the same setting and is still read; `retain_days` wins when both are set. |
| `audit.retain_files` | int | `20` | Number of rotated audit log files kept (`audit.log.1` … `audit.log.N`, each up to 5 MiB). The oldest is removed on rotation. |
| `audit.sweep_interval_hours` | int | `24` | How often (in hours) the retention sweep runs. Minimum: 1. The sweep is run as a background goroutine by `keylatchd`. |
| `gateway.endpoint` | string | `http://127.0.0.1:7878` | Full URL of the local gateway server. Override if you run the gateway on a non-default port. |
| `gateway.mode` | string | `local` | Gateway mode. One of `local`, `docker`, `hosted`, `off`. |
| `gateway.max_body` | int | `10485760` | Largest request body (bytes) the gateway inspects and forwards. Larger bodies are rejected with 413. |

## The canary setting

`mode` in `config.json` decides whether Keylatch injects a canary token next to the gateway token. It has nothing to do with the five runtime modes (`gateway`, `placeholder`, `adapter`, `minted`, `contained`) that decide how a credential reaches a process.

| Value | Canary injection | Experimental gates |
|-------|------------------|--------------------|
| `standard` (default) | off | off |
| `canary` | on | off |
| `custom` | set by `custom.canary_injection_enabled` | set by `custom.experimental_gated` |

With `canary`, `keylatch run` adds a synthetic token to the child's environment as `KEYLATCH_CANARY_<PROVIDER>` (for example `KEYLATCH_CANARY_ANTHROPIC`), shaped `klc-canary-<provider>-<16 hex digits>`. The audit log records `canary.injected` with the provider and session id, never the token.

```bash
keylatch config set mode canary
keylatch run --mode canary anthropic -- env
```

For `custom`, set the two flags in `config.json`:

```json
{ "mode": "custom", "custom": { "canary_injection_enabled": false, "experimental_gated": true } }
```

The setting is resolved from `--mode` on `keylatch run`, then `KEYLATCH_MODE`, then `mode` in `config.json`, then `standard`. `keylatch doctor` reports the result as the `mode.operating` check, and as `operating_mode` in `doctor --json`.

## Schema version

`version` is the config file's schema version. This release reads and writes `1`. A file without it reads as the current version. A file with a higher `version` was written by a newer keylatch: keylatch refuses it, tells you to upgrade, and leaves the file as it is, even when the file has fields this release does not know. See [Compatibility](compatibility.md).

## Example configuration

```json
{
  "version": 1,
  "backend": "op",
  "audit": {
    "enabled": true,
    "retention_days": 90,
    "sweep_interval_hours": 24
  },
  "gateway": {
    "endpoint": "http://127.0.0.1:7878",
    "mode": "local"
  }
}
```

## Environment variable overrides

Precedence differs by subsystem — there is no single global "env always wins"
rule:

| Subsystem | Precedence (highest first) |
|-----------|-----------------------------|
| Backend selection | `backend` (config.json) → `KEYLATCH_BACKEND`; no default, and a backend that is not supported is refused. **Config wins over env.** |
| Backend settings (e.g. `KEYLATCH_OP_VAULT`, `KEYLATCH_VAULT_ADDR`) | Config field (e.g. `op.vault`) → `KEYLATCH_*` env var → non-`KEYLATCH_*` alias (e.g. `VAULT_ADDR`) → default. |
| Canary setting | `--mode` flag → `KEYLATCH_MODE` env var → `mode` (config.json) → default (`standard`). **Env (and flag) win over config.** See [The canary setting](#the-canary-setting). |
| Path overrides (`KEYLATCH_CONFIG_DIR`, `KEYLATCH_DATA_DIR`, `KEYLATCH_AUDIT_PATH`, etc.) | `KEYLATCH_*` env var only — these have no config.json equivalent. |

Only `backend` and `mode` currently have documented env-var overrides in
`config.json`; `audit.enabled` and `gateway.endpoint` are config-only fields
with **no** environment variable override today (there is no reader for
`KEYLATCH_AUDIT__ENABLED` or `KEYLATCH_GATEWAY__ENDPOINT` in the codebase —
edit `config.json` directly to change them).

The gateway listen address (for `keylatch gateway up`) can be overridden
independently of the config file:

```bash
export KEYLATCH_GATEWAY_ADDR=127.0.0.1:7891
keylatch gateway up
```

See [Environment Variables](./cli/environment.md) for the full list of
`KEYLATCH_*` variables the CLI reads, including per-backend settings and their
non-`KEYLATCH_*` aliases (e.g. `VAULT_ADDR`, `AWS_REGION`).

## Config commands

```bash
# List all configuration values
keylatch config get

# Get a specific key
keylatch config get backend

# Set a key
keylatch config set backend op
keylatch config set backend bw
```

Credential values are rejected by `config set` — use `keylatch connection add` for credentials.
Numeric fields (e.g. `audit.max_size_bytes`) cannot be set via `config set`; edit `config.json` directly.
