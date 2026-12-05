# Policy

Keylatch denies by default. A connection can be used only when a policy says
so for the kind of process asking.

## One decision point

`run`, `run --action` and the gateway all ask the same function, `enforce.Decide`
(`internal/policy/enforce`). None of them re-implements a check, so one request
gets one answer wherever it is made. `keylatch policy check` asks it too, so a
dry run is always the real answer.

A request carries the connection, the capability asked for (`inject` for `run`,
`call` for `run --action`, the route capability at the gateway), the runtime, and the
caller kind. The answer comes from the first source that applies:

1. **The connection's policy document**, `policy.d/<connection>.json`, decides
   on its own.
2. **The rules file**, `policy.json`, when it has a rule that allows the request.
   A rules file that does not say `default_deny` denies whatever no rule
   allows; only an explicit `"default_deny": false` allows.
3. **The fallback document**, `policy.d/_default.json` (connection `*`).
4. Otherwise the request is denied with
   ``no policy for <connection>: run `keylatch setup` ``.

A policy file that cannot be read denies. A denial can be overridden only by a
grant that was issued with a human presence proof (`keylatch policy allow`);
a grant written without one is ignored.

`policy.json` patterns match exactly unless they end in `*`: `pnpm test` does
not allow `pnpm test -- rm`.

## Caller kinds

`internal/callerkind` is the one classifier. The control socket, the ssh-agent
socket, key operations, the mint policy, `run`, `run --action` and the gateway all take
the kind from it.

| Kind | Evidence |
|---|---|
| `agent` | an agent harness signal, a valid session ticket, or a harness among the caller's ancestors |
| `service` | the process's cgroup is a non-transient systemd service unit that systemd confirms has a unit file |
| `human` | an interactive terminal and none of the above |
| `host` | everything else: the residual class |

Evidence only ever moves a caller away from `human`. An agent that hides every
signal lands in `host`, never `human` or `service`: variables such as
`INVOCATION_ID` are not evidence. Under the system broker, a service is a unit
enrolled with the broker (see [service credentials](guides/service-credentials.md)). How each
operating system tells the kinds apart is in [classification](security/classification.md). A gateway
token records the kind it was issued for, in its signed claims and in the store;
an agent's token is an LLM-session token, so the gateway's agent route
restrictions apply to it. A stored record can only add restrictions to what the
claims say.

## Connection policy documents

One document governs one connection. The schema is
`schemas/connection-policy.schema.json`; unknown keys are rejected so that
nothing a policy author writes is silently ignored.

```json
{
  "schema_version": 2,
  "connection": "openrouter",
  "default": "deny",
  "max_ttl": "15m",
  "capabilities": ["inject", "openrouter.*"],
  "callers": {
    "agent": { "allow": true, "runtimes": ["gateway", "placeholder"], "exe": ["python3"] },
    "service": { "allow": true, "units": ["deploy.service"] },
    "human": { "allow": true },
    "host": "deny"
  }
}
```

- A caller kind with no entry is denied; `default` can only be `deny`.
- `runtimes` limits the runtimes the kind may use. A request with no runtime,
  such as `run --action`, is not covered by an entry that lists runtimes.
- `exe` limits the executables a `run` may start, matched against the command as
  written: `python3` does not cover `/tmp/x/python3`. It is not checked for
  requests without a command, such as gateway calls.
- `units` limits the systemd units of a `service` caller.
- `capabilities` limits what the connection may be used for, as globs.
- `max_ttl` caps the lifetime of a session token or child process.

Examples are in `examples/policy.d/`: `default.json` (the fallback: humans
only), `agent-gateway-only.json`, `service-only.json` and `human-only.json`.

## Runtimes, hosts, egress, filesystem and approval

A document can say more than who may use a connection. Every key below is
optional, and a document without them keeps the meaning above.

```json
{
  "schema_version": 2,
  "connection": "stripe-test",
  "hosts": ["api.stripe.com", "files.stripe.com"],
  "egress": { "allow": ["registry.npmjs.org"], "deny_private_ranges": true },
  "fs": { "write": ["${project}"], "read": ["${project}", "${toolchain_caches}"], "deny": ["~/.ssh", "${keylatch_state}"] },
  "commands": [
    { "match": ["/usr/bin/pnpm", "test", "**"], "runtimes": ["placeholder", "adapter"] },
    { "match": ["/usr/bin/make", "build"], "runtimes": ["contained"], "exe_sha256": "<64 hex digits>" }
  ],
  "callers": {
    "agent": { "allow": true, "runtimes": ["gateway", "placeholder", "contained"], "approval": "auto_if_contained", "ttl": "15m", "max_requests": 500 },
    "human": { "allow": true }
  }
}
```

- `runtimes` lists the runtime modes (`gateway`, `placeholder`, `adapter`, `minted`, `contained`) a kind
  may use. Without it an agent or host gets `gateway`, `placeholder`, `adapter` and `minted`, and a service
  also `contained`. (`raw`, an internal value that the policy schema accepts, is not a mode a person can choose
  and is never served over the socket.) A request names a runtime and is denied when it is
  not listed, with the allowed ones in the reason. A request that names none, such as `run --action`, is not
  covered by an entry that lists runtimes.
- `approval` is `auto`, `ask`, `auto_if_contained` or `presence`. The default is `auto_if_contained` for
  agents and hosts and `auto` for humans and services. Containment is the approval for every runtime but
  `contained`: it runs a sandbox with the egress path open to the bound hosts, so it needs an approval unless a command rule pins the exact
  command.
- `ttl` and `max_requests` bound a session for the kind; `max_ttl` bounds the document.
- `hosts` narrows the hosts the connection's credential may reach. Only a host both the provider template
  and the list name stays: the list removes hosts and never adds one.
- `egress.allow` lists the non-secret destinations a contained run may reach beyond those hosts, for
  example a package registry. Private, link-local and cloud metadata ranges are never reachable.
- `fs.write`, `fs.read` and `fs.deny` bound a contained run. Paths are absolute, start with `~/` or start
  with `${project}`, `${toolchain_caches}`, `${keylatch_state}`, `${browser_profiles}` or
  `${harness_config}`. A run whose project is outside `fs.write`, or inside `fs.deny` or a path that holds
  credentials, is refused. A write list that expands to nothing allows nothing.
- `commands` pin argv patterns. `match[0]` is an absolute path pattern compared with the executable the
  command resolves to (after `PATH` lookup and symlinks), never with the name as typed. The other entries
  match one argument each: `*` any one argument, a final `**` the rest. A matched rule narrows `runtimes` and
  may set `approval`. With `exe_sha256` the executable must hash to the pin and, with every directory above
  it, be owned and writable only by root; then `contained` runs without an approval. A pin that no longer matches
  denies the command rather than running it unpinned.

### Writing documents, backing them up and restoring them

`keylatch policy allow <connection> --as <kind>` creates a connection's document when it has none and
sets the entry for that caller kind; `keylatch policy deny <connection> --as <kind>` takes it away. Both
leave everything else in the document as it is and print what they kept.

`keylatch config backup` carries the policy documents together with the rest of the configuration, and
`keylatch config restore <archive>` puts them back as a set: it validates every document against the
schema, shows the diff with `--dry-run`, and replaces the connection policy atomically. With the system
broker installed, the restored documents go through the same signed policy change as `policy allow`, so the
approval shows what changes. A document that fails validation stops the restore before anything is written.

## Request budgets

A rule in `policy.json` can cap how often it lets a request through:

```json
{
  "id": "agents-openrouter",
  "actor": "claude-*",
  "connections": ["openrouter"],
  "capabilities": ["*"],
  "budget": { "max_requests": 100, "window": "1h" }
}
```

`max_requests` is a whole number above zero. `window` is a Go duration such as `"1h"` or `"24h"`, at
least one second. The budget is enforced by the gateway on the rule that allows the request, and it
is counted separately for each actor (the verified token's actor) and each connection. A rule that
carries a budget needs an `id`, and no two budgeted rules may share one.

The window slides. A request counts until it is a full window old, so the budget does not reset at a
fixed moment: with 100 requests per hour, the 101st in any 60 minutes is refused, and a slot frees
when the oldest counted request leaves the window.

A request over its budget is refused with `429`, a `Retry-After` header in whole seconds (the time
until the oldest counted request leaves the window, rounded up, never below 1), and a response body that
carries no values:

```json
{"actor_hmac":"...","capability":"openrouter.chat.completion","limit_type":"request_budget","limit":100,"window":"1h","retry_after_seconds":412}
```

Where a rule that matches carries a budget, that budget decides, and the operator-wide defaults
described below do not apply to the request.

The refusal is audited as a `gateway_call` event with `error` set to `budget_exceeded` and the HMAC of
the actor, the connection, the limit and the window. A refused request does not use a slot.

Counts are kept in `gateway/budgets/` under the configuration directory, beside the gateway's other
state, in a directory only its owner can use. They survive a restart of the gateway or the broker.
Only one gateway can keep budgets in a state directory; a second one refuses to start and says so. A
gateway whose budgets cannot be opened does not start, and one that cannot record a request refuses
it with `503`, because ignoring the budget would let every request through. Records that cannot be
read are skipped and logged, and the rest still count.

`keylatch gateway up --budget-per-hour N` and `--budget-per-day N` set an operator-wide default of `N`
requests per 1h or 24h for each actor, counted across all connections on the same counters. A default
applies only where no rule with a budget matches the request. Where one does, the rule's budget
replaces the defaults for that actor and connection; the two are never added together. A value that
is not a whole number rounds up, and a negative or non-numeric value is refused.

Durability and the clock. A request is appended to the log with one write and no fsync, so a crash of
the gateway loses nothing, while a loss of power may lose the last few requests. The log is rewritten
without expired requests when the gateway starts and stops, and during a run as it grows, through a
temporary file and an atomic rename. Windows are measured on the wall clock: setting the clock back
makes counted requests last longer, and forward makes them expire early. A request recorded more than
a minute ahead of the clock when the gateway starts is treated as damaged and skipped, with a log
message. Counters are named in the log by an HMAC under a key derived from the gateway signing key, so
the file holds no actor or connection names; a new signing key starts every budget empty.

A policy file that carries the old rate-limit key on a rule is refused on load, with a message that names `budget.max_requests` and `budget.window`.

## Commands

| Command | What it does | Needs a human |
|---|---|---|
| `keylatch setup [--force]` | writes `policy.json` (no rules), `policy.d/_default.json` and `policy.examples/` | only with `--force` over an existing policy |
| `keylatch config restore <archive> [--dry-run]` | validates every file, prints the diff, replaces settings and the connection policy atomically | yes; the approval shows the diff |
| `keylatch config backup [--output <file>]` | writes the connection policy documents, with the rest of the configuration, to an archive | no |
| `keylatch policy check <connection> --as agent\|host\|service\|human [--runtime <r>] [--action <a>] [--json]` | read-only dry run | no |
| `keylatch policy allow <connection> --as <kind>`, `keylatch policy deny <connection> --as <kind>` | change a connection's policy document | yes |
| `keylatch policy allow <actor> <connection>`, `keylatch policy deny <id>` | issue a grant or a rule, or revoke one | yes |

A human at a terminal means an interactive terminal that no agent harness
owns, plus the platform prompt where one is available. Nothing in the
environment changes that outcome. See the [threat model](security/threat-model.md) for what
in-user presence does and does not stop.

An import that contains an invalid file changes nothing. The new set is staged
next to the store and swapped in, so a reader sees the old set or the new one.

## Approvals

A request that policy sends to approval waits as a pending record until a person decides it. Deciding is human-only:

- `keylatch policy approvals`, with `--approve <id>` or `--deny <id>`, is refused inside an agent session (exit 2) and needs an interactive terminal on standard input. Piped, scripted and agent tool-call invocations are refused.
- Without the system broker, the first `keylatch policy approvals` asks you to choose an approver passphrase (at least 12 characters). It is read only from the terminal, never from a flag, file or environment variable. Every decision is signed with a key derived from it; an approval that is unsigned, signed with another key or edited after signing is rejected. The public half is stored in `approver.json` in the configuration directory (mode 0600).
- With the system broker, the broker authenticates the request you are shown through operating-system presence (an authorization dialog on macOS, Windows Hello or your password on Windows, polkit on Linux). The signature covers exactly the request shown; if the request changes between display and decision, nothing is signed.
- A request is valid for at most one hour, and an approval can be used once, within 15 minutes of the decision. Pending records expire and are denied by a sweep the gateway runs.
- The gateway has no approval endpoints.

```bash
keylatch policy approvals
keylatch policy approvals --approve 7c1f --reason "weekly report"
keylatch policy approvals --deny 7c1f
keylatch policy approvals --deny --all --yes
```

Pending records live in the approvals directory under the configuration directory (`KEYLATCH_APPROVALS_DIR` overrides it); the broker keeps its own. Every decision is also an event in the [audit log](reference/audit-log.md). The `approval` field of a connection policy document (`auto`, `ask`, `auto_if_contained`, `presence`) decides which requests wait for a person.
