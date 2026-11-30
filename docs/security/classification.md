# Caller classification and fail-closed gates

Keylatch classifies every caller of the broker and the control socket (human, agent, service, host, machine). Classification is for accuracy: it chooses defaults and rules. **Security does not depend on it for the actions below.** A caller that cannot be proven human gets agent rules, and every human-only action needs a valid presence proof whatever the caller was classified as. This page records the audit behind that rule.

## The rules

1. **Not proven human is agent.** The broker classifies with `NoHuman`, so no peer is ever `human` there: a human is whoever holds a presence proof for one request. The one classifier is `callerkind.Classifier.Peer`; the broker has a single instance of it, shared by every partition's control server. The `control` server of the in-user daemon uses the same function. `Kind.Constrained` is true for everything but `human`, including unknown or empty kinds.
2. **One rule for human-only actions.** `callerkind.Result.MayAskPresence` is true only for `host` and `human`. Agent, service, machine and unknown callers are refused without a prompt. A caller for whom it is true still needs a valid proof: the broker checks it in `dispatch`, and each handler checks it again (`notProven`), so a new route to a handler cannot skip it.
3. **A proof is for one request.** It is bound to the user and to the request digest, is spent on first use, and expires after 60 seconds (`ProofTTL`). A proof for another request, another user, or one already used is refused.
4. **Prompts cannot be spammed.** One prompt per user at a time. Three declined or unanswered prompts in a row from the same requester (the user and the control group of the asking process; the whole user where no group is known) lock that requester out of prompts for five minutes, audited, so an agent that keeps asking does not lock out the human's own prompts from another group. Limits: an agent in the human's own terminal control group can still lock the human out for those five minutes; macOS and Windows have no control group, so there the count is per user; and a process that can create fresh scopes can dodge its own lockout (the one-prompt-at-a-time rule still applies). The prompt names the executable the kernel resolved for the requesting process (not its self-chosen name) and its parent, on top of the request summary. On Linux the executable is read from `/proc/<pid>/exe`; on macOS and Windows it is the path the platform identification read.
   For a policy change the summary lists the files added, changed and removed against the policy in force, then one `widens:` line per file and kind of change, most serious first: a caller newly allowed, a runtime or command rule added, an approval weakened, a deny removed, default deny or enforcement turned off, a limit raised or dropped, then plain additions (hosts, egress, paths). Only plain additions are cut when there are many; every other line is always shown. Files are decoded with the real policy types, and a key the schema does not know makes the line `cannot be shown`. When nothing widens the summary lists what was checked.
5. **A new operation cannot ship unclassified.** `TestEveryBrokerOpIsClassified` and `TestEveryControlOpIsClassified` read the operation constants from `internal/brokerapi/api.go` and `internal/control/wire.go` and fail until the new operation is in the table of `internal/brokerd/misclassified_test.go`.

## Human-only actions and their gates

| Action | Operations | Gate (any caller kind) |
|---|---|---|
| Policy change | `policy.accept`, `policy.import` | `brokerapi.Privileged`: proof bound to the request, checked in `dispatch` and in `changePolicy` |
| Secret change, setup scope | `secret.set`, `secret.delete`, `migrate.import`, `migrate.import_sources` (`broker adopt`) | same |
| Admin scope | `migrate.export`, `keys.rotate`, `sync.apply`, `sync.rotate`, `machine.issue`, `machine.revoke`, `machine.listen` | same |
| Service enrolment | `service.enroll`, `service.revoke` | same, plus a re-check in both handlers |
| Approvals | `approval.decide` | `MayAskPresence`, then a presence prompt for the peer inside the handler; the signed approval carries the proof digest |
| Key operations (here: allowlist changes) | control `key_policy` `allow` | allowlist edits refused for constrained callers; a `host` is let through only to the presence prompt (`KeyPeerPresence`), and nothing is written unless it is answered. `revoke` only narrows and is open |
| Key use (not human-only by design) | control `key`, `key_agent` | "Key operations" as a human-only action means changes to the allowlist. Use is bounded by the allowlist a human approved, with no per-call presence, and a host gets exactly what an agent gets (`TestKeyUseOfAHostEqualsAnAgent`: sign where allowed, no decrypt without `agent_decrypt`, the same ssh-agent key list). Constrained callers cannot decrypt unless the entry says `agent_decrypt`; `key_agent` is always constrained |
| `raw` | control `run_session` with the `raw` runtime | refused for everyone ("never served over the socket"); connection policy also rejects `raw` for any non-human kind |
| Value verbs | control `exec` of `get`, `export`, `backup`, `mint` | refused to constrained callers; a human is only told to run it locally |

## What a misclassified agent gains, per operation

"Misclassified" means classified `host` (no agent evidence, or it slipped out of its agent scope), including a process in the agent scope that writes its pid into another `cgroup.procs` it owns. The table test runs each of these callers: a literal host, no cgroup, a peer outside every registered scope, and the escaped process (shown first as agent, then as host after the move).

Every human-only operation that has an observable effect is shown refused with no proof, a forged proof and `presence.begin` with nobody at the machine (response code `presence_required`, nothing changed, no audited success). For each such operation, a second test shows that a proof for another request, a proof for another user and a spent proof are refused, and that a valid proof does work. `sync.apply` and `sync.rotate` have no observable effect without a manifest and live targets; they are checked by response code only, and their effect with a proof is covered by `sync_test.go`.

| Operation | Gain as host without a proof |
|---|---|
| `policy.accept`, `policy.import`, `secret.set`, `secret.delete`, `migrate.*`, `keys.rotate`, `sync.apply`, `sync.rotate`, `service.enroll`, `service.revoke`, `machine.*` (except list) | none |
| `approval.decide` | none; the approval stays pending |
| control `key_policy allow` | none; no policy is published |
| control `run_session` `raw`, `contained` without a contained config | none |
| control `exec` value verbs | none |
| control `key`, `key_agent` | only what a human already put in the allowlist |
| `status`, `secret.list`, `policy.check`, `policy.export`, `audit.head`, `approval.list`, `service.list`, `machine.list`, `session.verify` | metadata (names, versions, counts, state), never a value. An agent can already read most of it |
| `sync.diff`, `sync.drift` | read-only; the engine sends a value only to the hosts of that connection's provider (`verifyAllowlist`) |
| `service.release` | none without the capability and an enrolled systemd unit cgroup (Linux), or the per-service SID in the peer's token and the enrolled executable (Windows); the agent kind is refused |
| `presence.begin` | a prompt the human can decline; the sentence shown is built from the request, one prompt at a time per user |
| default policy | `host` and `agent` get the same runtimes (`gateway`, `placeholder`, `adapter` and `minted`) and `auto_if_contained`. `contained` needs an approval, and `raw` is never granted to them. An operator who writes a more generous `host` rule widens what a misclassified agent gets; that rule is itself signed under presence |

## Gaps found

| Gap | Status |
|---|---|
| The checks `res.Kind == agent` let a service, machine or empty kind reach a presence prompt. | Fixed: `MayAskPresence` is an allow list (`host`, `human`); everything else is refused without a prompt. |
| Human-only handlers relied only on `dispatch` having called `authorize`. | Fixed: each handler in `admin.go` and `services.go` refuses a context that did not pass `authorize` for its own operation. The sync and machine handlers sit in files outside this package's gates and rely on `dispatch` alone (tested through it). |
| A new operation could be added without being placed in this audit. | Fixed: the completeness tests above. |
| `session.end` from a process other than the launcher. | Not possible: a session can only be ended by its launcher, whose pid and start time are pinned at registration. |
| `session.register` of an id that is already live. | Not possible: a live session id cannot be registered again. |
| A same-user process answering a presence prompt itself. | macOS: the dialog is the system's, shown in the console session by a root prompt program on an authorization that exists only in that program, so the requester holds nothing a dialog could be attached to and a dialog it opens itself shares nothing with the broker's. Windows: the password prompt is shown by a SYSTEM helper on the secure desktop and the password never passes through a process of the user; a request that carries a password is refused, so phishing the password gains nothing; Windows Hello is stronger and, once enrolled, required. Linux: polkit. |
| The `sync.*` and `machine.*` handlers (`sync.go`, `machines.go`) do not repeat the proof check. | Current behaviour: they are reached only through `dispatch`, which the tests cover. |
| The policy prompt did not say what a change widens, and request text (listen address, unit names, machine names) was shown unquoted, so a newline could start a forged line. | Fixed: the prompt lists files added, changed and removed against the policy in force and a `widens:` line for each caller allowed, runtime added, approval weakened, host, egress or filesystem entry added and deny turned off. All request text is quoted. |
| A prompt could be raised by an unexpected program and clicked through. | Reduced: the prompt names the kernel-resolved executable and its parent, and repeated declines lock that requester out. A human can still approve the wrong thing. |
| `release.go` still tests `res.Kind == agent` for `service.release`. | Current behaviour: the capability and unit checks make it harmless. |
| Client-side `callerkind.Local` (CLI, mint policy, gateway tokens) labels a process `human` when it has an interactive terminal and no agent signals. | Current behaviour: it is a label for audit and client policy, not a gate: the daemons reclassify every request themselves. |
| The in-user `keylatchd` runs the control server with no `NoHuman`, so a same-user process with no evidence is `human` there. | By design for the in-user install. The proof gates are the same: allowlist edits there still need `KeyPresence`, and `raw` is never served. The broker is the install that claims more. |

## Processes an agent does not spawn itself

A process that an agent does not spawn itself is not traced back to the agent. If an agent asks `systemd-run --user`, D-Bus activation, cron, `at` or `ssh localhost` to start a process, that process lives in another cgroup, descends from the user manager, sshd or cron instead of the launcher, and carries no ticket, so the broker classifies it as host, not agent. A host peer still cannot perform human-only actions: those need a presence proof that only the person at the machine can approve. If the daemon cannot read other users' processes in /proc (a hidepid mount without the daemon's group), it cannot prove ancestry. It logs this at start, and every process of a user with a launched agent session then counts as an agent. Mounting /proc with gid= set to a group the daemon belongs to restores ancestry checks.

### Windows

On Windows a launched agent is a process in the job object the broker created for the session, and a process cannot leave it. A process the harness gets started outside the job (through Task Scheduler, WMI, DCOM or service activation) is not in the job, so the broker classifies it as host, not agent. A host peer still needs a presence proof for every human-only action. While the user has a session job, a peer whose job membership cannot be read counts as an agent.

### macOS

On macOS `keylatch run --agent` registers the launcher with the broker, which pins it by audit token (pid, start time and PID version) and records the launcher's own ancestors, the terminal and the shell, with their PID versions. The broker walks a peer's parent links with `proc_pidinfo`, public API only, and checks pid, start time and PID version at every step. A peer whose walk reaches the launcher first is an agent. A peer whose walk reaches one of the recorded ancestors first is the user's own and classifies as host. While the user has a live session, a peer whose lineage cannot be proven counts as an agent: one reparented to launchd (a double-forked grandchild), one whose PID version does not match, or one the broker cannot read. Registration is refused when the launcher's ancestor chain cannot be read down to launchd, and a build without cgo cannot register a session, so `keylatch run --agent` fails instead of starting an unclassified harness. Nothing in the walk depends on code signing.

An agent can still get a long-lived process of the user's own to start a process for it: `osascript` with `do script` or `open -a Terminal` (Terminal.app is a recorded ancestor), `tmux new-window` or `send-keys` into a tmux server started from the user's shell, or keystrokes sent into a terminal. The new process descends from that ancestor, so the broker classifies it as host, not agent. A host peer still needs a presence proof for every human-only action, so this removes only the agent gate. While a session is live, a process of the user's that is not below the launcher's own terminal (another terminal application, say) cannot be proven and counts as an agent: run human-only commands from the terminal that launched the session.

## What only a real install proves

The in-process tests prove the gates and the real classifier and presence-proof code. They do not prove the peer identity (`SO_PEERCRED`, the macOS audit token, the Windows pipe), the cgroup of a process that moved itself, or the platform presence method (polkit, Touch ID, Windows Hello). `tests/broker/misclassified_test.go` runs the CLI against an installed broker with no presence rule and checks that nothing changes.
