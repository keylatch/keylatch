# The daemon socket

`keylatchd serve` owns the vault, the signing keys and the policy. The `keylatch` client holds no key
material: `status`, `list`, `doctor`, `describe`, `explain`, `call`, `run` and `key` go to the daemon over an
owner-only Unix socket (`$XDG_RUNTIME_DIR/keylatch/keylatchd.sock`, `KEYLATCH_SOCKET`), so they work by bare
name inside a sandbox that hides Keylatch state and exposes only the socket.

## Who is asking

The daemon decides the caller kind itself and never trusts the client to say. One classifier serves the
control socket, the ssh-agent socket, key operations and the mint policy.

| Kind | Evidence |
|------|----------|
| `agent` | a signal the client reports, a valid session ticket, or a known harness among the peer's ancestors (Linux: the `/proc/<pid>/stat` parent chain with each process's executable and command line; macOS: the kernel process table) |
| `host` | none of the above, but the peer is outside the daemon's namespaces, or is `keylatch-relay` |
| `service` | a process the service manager started (local checks only) |
| `human` | same user, same namespaces, no agent evidence |

Evidence only moves a caller away from `human`. A client can add signals and cannot remove what the daemon
sees: an agent that sends nothing and runs outside every sandbox is still `agent` while a harness is among its
ancestors. An agent that also hides its ancestry (for example by double-forking out of the harness's process
tree) is `host` at best, so policy should allow `host` only where that is acceptable. Constrained callers
(`agent`, `host`, `service`) are refused `get`, `export`, `backup` and `mint`.

## Reading the vault

On Unix systems, the verbs the daemon runs for a caller it classifies as human (`run --action`, `connection list`,
`connection show` and the others it serves) read the vault through the daemon. These verbs are `keylatch` child
processes. The daemon opens the vault itself, on the first read, and gives each such child one end of a socket pair as its
descriptor 3, named by `KEYLATCH_BROKER_STORE_FD`, with the backend's name in `KEYLATCH_BROKER_STORE_NAME`. The child can
read secrets and their expiry through it and can neither write nor delete. It never holds the vault identity or a key
derived from it, so the macOS keychain password is asked once, by the daemon, and the dialog names keylatchd. The first
time keylatchd reads the identity, macOS also asks whether to allow keylatchd to use the keychain item, because an item
trusts only the program that created it: choose Always Allow once. The descriptor is closed on exec: a program the child
starts does not get it.

The verbs run for an agent, host or service caller get no store and no `KEYLATCH_BROKER_STORE_*` variable: they open the
vault themselves, as they do without a daemon, so a per-process dialog stays that caller's consent gate. On Windows the
daemon gives no caller a store.

The daemon fixes the backend and the vault and keyring paths when it starts. If the configuration later names another
vault, the reads are refused with an error that says to restart keylatchd, and the daemon logs it. It opens the vault
again when the vault's own files change, so a `connection add`, `connection remove` or `secret add` made by another
process shows in the next read. If the daemon cannot open the vault, for example because the dialog was cancelled, it
answers the reads that follow for a few seconds with that error and then asks again. The daemon records one
`run.decided` and one `run.exited` event for each verb, and its reads for the child add none. A daemon from an older
release passes no descriptor, so its verbs open the vault themselves.

## Starting the daemon

On macOS in in-user mode, when the vault would show the keychain password dialog in each process, `keylatch run`,
`run --action`, `connection list` and `connection show` start `keylatchd serve` themselves if no daemon answers, and
send the command to it. This happens only for a person at a terminal: not for an agent session, not without a terminal,
not with `--no-daemon-start`, not with the system broker installed, and not unless `keylatchd` is the file beside the running `keylatch` after resolving links, owned by you or root and not writable by its group or others. The daemon starts with your environment minus the variables that belong to one session, and the command goes to it only once it answers a request.
A run with flags the daemon cannot carry (`--allow`, `--mode`) stays local. If the daemon does not start or does not
answer, the command runs in the `keylatch` process as before. Commands that write (`connection add`, `connection
remove`, `secret add`) always run in the `keylatch` process.

## Streaming

Served verbs stream. Output reaches the caller as the verb produces it, in frames of at most 32 KiB, and
standard input is forwarded the same way, so `keylatch run ... --action < body.json` and interactive verbs behave as
they do locally. There is no limit on total output; a slow reader slows the verb instead of growing a buffer.
A verb that runs longer than five minutes is stopped.

## Audit

Every decision on the socket writes one value-free event, whether it allows or refuses:

- `run.decided`: `op`, `verb`, `connection`, `runtime`, `child_location` (`caller` when the client starts the child,
  `daemon` when the daemon does), `caller_kind`, `harness`, `argv_sha256`, `cwd_sha256`, `hosts`, `run_id`, and
  `reason` for a refusal.
- `run.exited`: `run_id`, `exit`, `duration_ms` and `bytes_relayed`. For a session the client started, the exit
  status is what the client reports; a run whose client never reports is closed as `expired`.
- `approval.requested`, `approval.granted` and `approval.denied` record decisions that wait on an approval.
- A contained run (the contained mode, see [Runtime modes](runtime-modes.md)) is decided and recorded the same
  way, with `child_location` `daemon`, `sandbox_sha256` (a digest of the command, project, paths, hosts and
  limits, never of the environment) and `approval_id` when an approval was collected. Its `run.exited` adds the
  number of redactions, and `egress.denied`, `contained.leak_suspected` and `sandbox.degraded` events record what
  the sandbox refused or could not apply.

## Contained runs

A client asks for the contained runtime with one `contained` request that stays open for the run. The daemon answers with a
first frame that says the run started, then streams the child's output in frames, and the client sends frames
for standard input, terminal resizes and signals. The final frame carries the exit status. The daemon starts the
child in its own sandbox, so the client holds no value and the host sandbox around the client needs no change.

Argv and cwd appear only as SHA-256 digests; tokens, placeholders and credentials never appear. When the audit
log cannot record a decision, the daemon refuses it: `keylatchd serve` does not start without an audit log.

## The system broker socket

On Linux, `sudo keylatch setup broker` adds a second daemon, `keylatchd broker`, under the `keylatch` OS user
(see [the broker guide](guides/broker-linux.md)). It listens on `/run/keylatch/broker.sock` (`KEYLATCH_BROKER_SOCKET`),
which systemd creates with mode 0666: any local user may connect, and the daemon decides who is admitted.

The protocol is the one above, with broker operations added. For each connection the daemon reads the peer's uid, pid and a
pidfd from the kernel, the process start time and the control group, admits only ordinary users, and serves the
user from a private partition under `/var/lib/keylatch/users/<uid>/`. It checks the pidfd again once it has read the
request, so a request that arrives from a recycled PID is refused.

When the socket exists, the client prefers it to the user-level socket (unless `KEYLATCH_SOCKET` names one), accepts it
only when it is owned by root (socket activation) or by `keylatch`, and refuses to fall back to local key files if
nothing answers. The caller kinds differ from the user-level daemon: a peer with no agent evidence is `host`, because
`human` means a presence proof bound to the request, and a peer inside a registered agent scope or carrying a
daemon-signed ticket is `agent`.

The broker also serves `approval.list` and `approval.decide`. Listing returns the connected user's pending requests,
their complete plan summaries and review digests. A decision carries `approval: {token, digest, decision, reason}`,
where `decision` is `approve` or `deny`. The broker reloads the request, compares the digest, and asks its trusted OS
presence method to authenticate that exact plan for the socket peer. Agent callers cannot open a prompt. A changed
request, expired approval, departed peer, invalid policy or failed audit leaves the request unsigned.

Broker decisions use an Ed25519 key derived separately for each user from the protected key hierarchy. The run
approver pins that user's public key and consumes an approved decision once. A copied decision cannot authorize a
different user or command. Standalone daemon approvals continue to use the locally configured approver passphrase.
Shell arguments in review summaries retain newline and control bytes as visible escapes.

`keylatch policy approvals`, `approve <token>`, `deny <token>` and `deny --all` use broker records when the system
broker is installed. Decisions still require a human terminal; the broker performs OS confirmation and signing,
so no local approver passphrase is requested. Bulk denial authenticates each exact request, even with `--yes`;
a refusal stops the operation and reports how many requests were already denied. An explicit `KEYLATCH_SOCKET`
selects that endpoint for approval operations and requires broker support. Existing socket-owner verification
still applies: explicit sockets must be owned by the caller or root. An unreachable or refusing broker never
falls back to local approval files.

The UI exposes the same records at `GET /api/approvals` as a JSON array. `GET /api/approvals/stream` emits
`approval` events when records change; the bounded stream reconnects automatically. Both require the UI session.
`POST /api/approvals/{token}/approve` and `/deny` accept only `{digest, reason?}`, require an admin session and CSRF
token, and forward the displayed digest to the broker. The `/v1/approvals` aliases have the same protections.
The UI shows the complete plan and expiry; expiration disables decisions without manufacturing a denial.
Leaving the inbox cancels an outstanding decision request and its broker presence prompt. An unavailable broker
returns an error rather than an empty inbox or a successful decision.

The desktop sidecar registers its five authenticated IPC methods before announcing its base URL. The ready
message contains no bootstrap credential. `MintBootstrapToken` returns a single-use token valid for at most
one minute; `POST /__bootstrap` exchanges `{token}` for the HttpOnly session cookie, the CSRF cookie and a
`{proof}` body without putting that token in a URL. Every UI request must carry the proof in `X-Keylatch-Proof`. Tokens are bound to the existing UI session and cannot extend its lifetime.
IPC event subscriptions use separate bounded connections, so they cannot monopolize bootstrap or health calls.
Idle frame reads and blocked writes time out; shutdown closes clients before clearing the IPC key.

## `keylatch-relay`

Some harness sandboxes cannot reach a Unix socket at all. For those, `keylatch-relay` is a separate, tiny binary
meant to be run outside the sandbox as the harness's excluded command. It copies its standard input to the
daemon socket and the reply to its standard output. It ignores its arguments, holds no key material, never
starts a process and links no code that can. What a caller sends through it is the daemon's to decide, and the
daemon classifies the relay's callers as `agent` or `host`, never `human`.

The relay connects to `$XDG_RUNTIME_DIR/keylatch/keylatchd.sock`, or to the path fixed at build time with
`-ldflags "-X github.com/keylatch/keylatch/internal/socketrelay.DefaultSocket=<path>"`. `KEYLATCH_SOCKET` is
honored only for a socket owned by the same user inside a directory only that user can write; the daemon must
also run as that user.

Install it root- or package-owned, so that nothing running as you can replace a command the harness runs
outside its sandbox:

```
sudo install -o root -m 0755 keylatch-relay /usr/local/bin/keylatch-relay
```

`keylatch doctor` warns when the relay on your `PATH` is writable by your user. Then list it as the excluded
command for the harness:

- **Claude Code**: add `keylatch-relay:*` to `sandbox.excludedCommands` in `settings.json`, and leave
  `keylatch` out of that list.
- **Other harnesses**: use the harness's equivalent of an unsandboxed command allowlist, with the absolute path
  of the installed relay and nothing broader.
