---
title: Audit log
description: What the audit log records, how it is protected, how to read, verify and export it, and what happens when it cannot record.
---

# Audit log

The audit log records every decision Keylatch makes about a credential: each run, call, mint, connection change, policy change, presence decision and security block. It never records a value. It is an append-only file in which each event is chained to the one before, so removing or editing an event in the middle breaks the chain and `keylatch audit verify` finds it.

## If the log cannot record, the request is refused

Audit is required, not best-effort. Each event is written to the log file before the response to the request is sent. If the log cannot be written or opened, the operations that must be audited are refused: `keylatch run` writes exactly one `run` event and is refused while the log cannot record it, and `keylatch gateway up` and `keylatch connection add` exit with a security error when the log cannot be opened. While the log cannot record, the gateway refuses every request with `503 audit_unavailable`. `keylatch gateway up --no-audit` turns that protection off on purpose: it needs a human at the terminal, runs in the foreground only, and the gateway then serves credentials without recording them. `keylatch gateway status` reports `audit: off` while it runs. The broker and the vault refuse any operation that carries no audit emitter. `keylatch doctor` reports this as `audit.writable`.

Writes are flushed in batches. An event is in the file before the request is answered, so a crash of the Keylatch process loses nothing, and the fsync that makes it durable follows within 100 ms or after 64 events, whichever comes first. A power cut can lose the events of the last 100 ms. Rotation and shutdown fsync first. If a write or an fsync fails, the log stays failed: every later event is refused until the log is opened again. A failed write can leave an incomplete last line; on the next open those bytes are moved to `audit.log.torn` beside the log and the log is cut back to its last complete line, so the chain continues and nothing is dropped unseen.

## What is recorded

Each event holds the action, the time, the outcome (`ok`, `denied`, `error` or `warn`), the connection or provider and the fields that action allows. The allowed fields are listed in code per action, and anything else is replaced by a keyed hash before writing. No event carries a value, key or token.

| Group | Actions |
|---|---|
| Runs and calls | `run`, `run.decided`, `run.exited`, `call`, `mint`, `release` |
| Connections and policy | `connect`, `set`, `policy.change`, `binding.created`, `binding.widened`, `binding.narrowed`, `binding.refused` |
| Presence and approvals | `presence.decision`, `approval.requested`, `approval.granted`, `approval.denied` |
| Blocks | `security.block`, `guard.block`, `canary.tripped`, `contained.leak_suspected`, `sandbox.degraded` |
| Backup and broker | `config.backup`, `config.restore`, `broker.adopt`, `broker.export`, `migrate.import`, `service.enroll`, `service.revoke`, `machine.issue`, `machine.revoke` |
| Vault operations | `sync.write`, `sync.delete`, `sync.rotate.*` |

`connect`, `set`, `policy.change` (including refused attempts), `presence.decision` and `guard.block` are written by the CLI after the action or refusal, so a log that cannot be opened loses the event but never undoes the action. A `run` event holds the token's identifier, so you can follow the gateway calls made with one token.

## Protection

Each line carries a chain header with its sequence number and the hash of the previous line. The chain hash is a keyed hash. Its key is derived from a secret that Keylatch keeps wrapped by the vault key and from the audit salt, so the salt file alone does not let anyone forge a line. Event bodies are encrypted. The log file and its directory are readable by the owning account only; without the broker that is you, and `keylatch doctor` checks the permissions. With the [system broker](../guides/broker.md) the log and its keys belong to the broker's account.

Every 1000 events Keylatch also writes the head of the chain (its sequence number and hash) to the operating system's log, where an edit to the log file cannot reach it. `keylatch audit verify --anchor <file>` checks a head you saved from `keylatch audit tail --json` against the log, which finds events cut from the end.

```bash
keylatch audit tail --json -n 1 > anchor.json
keylatch audit verify --anchor anchor.json
```

The audit log is evidence of what happened, not a boundary. Whoever can write the log file and holds the chain key can forge it, which is why the broker moves both out of your account.

## Reading the log

```bash
keylatch audit tail -n 50
keylatch audit tail --follow
keylatch audit tail --since 7d --outcome denied
keylatch audit verify
keylatch audit export --since 2026-01-01T00:00:00Z --output audit.jsonl
```

| Command | What it does |
|---|---|
| `audit tail` | The last `-n` events (20 by default), or with `--since` the events of the past duration, narrowed by `--agent`, `--outcome` and `--provider`. `--follow` keeps printing new events. `--json` prints JSON Lines. |
| `audit verify` | Verifies the chain of the log. `--json` prints the result as JSON. A log shortened by a prune starts after a checkpoint kept beside it; verify reports the sequence number it starts after, and fails a log that starts after the first event without a matching checkpoint. |
| `audit export` | Writes the events of a time range (`--since`, `--until`) as JSON Lines, to standard output or to a file (`--output`, mode 0600). It verifies the chain of each log file that can hold events in the range first, and writes nothing if that fails. Each line holds the event with its file, sequence number and chain hash. |

`audit export` is refused in an agent session: the log tells a process which prompts you approved and which signals classified it.

To send events to a SIEM, run `keylatch audit export` on a schedule and ship the JSON Lines file with your own collector. Keylatch has no built-in forwarder.

## Rotation and retention

The log rotates when it passes `audit.max_size_bytes` (5 MiB by default). Rotated files are named `audit.log.1`, `audit.log.2` and so on, and `audit.retain_files` of them are kept (20 by default). A rotation writes a sentinel event at the end of the old file and one at the start of the new file that carries the hash of the old file's last line, so the chain continues across the boundary. If a rotation fails, the log keeps writing to the current file and retries a minute later. If no file can be written at all, the log is unavailable and credential requests are refused until it can be opened again.

`audit.retain_days` (365 by default, 1 to 3650) sets how long events are kept. The daemon prunes events older than that once a day (`audit.sweep_interval_hours`), and `keylatch audit export --prune` prunes after an export. A prune removes only the oldest lines and writes a checkpoint, `audit.log.pruned`, with the sequence number and chain hash of the last removed line, so the shortened log still verifies. Pruning never touches other files in the configuration directory.

`config set` does not take numeric settings: edit `config.json` (see [Configuration](../configuration.md)).

```json
{ "audit": { "retain_days": 90 } }
```

## With the system broker

With the broker, the log and its keys belong to the broker's account, so `audit tail`, `audit verify` and `audit export` go through the broker.

- You see your own events: those the broker recorded for your user id, which it takes from the socket and never from the request. Events of the broker itself, such as a key rotation, belong to no user and are never shown.
- A request returns at most the newest 1000 events and says so when it cuts the answer short. `tail --follow` polls.
- Reads are limited to about two a second per user, and the broker runs one scan at a time. A read over the limit is answered "busy, try again", and `tail --follow` retries on its own.
- `audit verify` checks the chain inside the broker and prints "audit chain verified" or the line where it fails, with no counts or events. It does not take `--anchor`.
- `audit export --prune` is refused: the broker prunes its own log.
- An agent process cannot read the trail.
