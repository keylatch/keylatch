---
title: The Linux broker
description: Install the system broker, adopt your in-user secrets, approve privileged changes, rotate its keys and go back.
---

# The Linux broker

On Linux with systemd, Keylatch can run as a broker daemon under its own OS user. Agents get capabilities, never keys: the keys, the secret store, the policy and the audit log belong to the `keylatch` account, and a process running as you cannot read them.

Without the broker, Keylatch runs in **in-user mode**: the same commands, but everything lives in your account, so it raises the cost of a leak and is not a boundary against a determined process running as you. `keylatch doctor` says which mode is active and warns while you are in in-user mode on a machine where the broker is available. See [Security](../security.md) and the [threat model](../security/threat-model.md).

## What you need

- systemd 250 or newer (encrypted credentials), on Linux 5.3 or newer.
- polkit, for presence: your own password, asked through the desktop's authentication dialog every time. Without it the daemon refuses every privileged request.
- Root for the one-time install.

### Without systemd

On Linux without systemd as the running init (Alpine with OpenRC, Void with
runit, most containers), the broker cannot run, and in-user mode is the
supported setup. `keylatch setup` says so, lists what in-user mode protects and
what it does not, and completes in in-user mode. `keylatch setup broker`
refuses with the same explanation and changes nothing. The deb and rpm
packages still install; their install script prints that the broker is not
available. A broker under OpenRC or runit is not planned.

On WSL, systemd is one setting away: add `systemd=true` under `[boot]` in
`/etc/wsl.conf`, run `wsl --shutdown` from Windows, and run
`sudo keylatch setup broker` again. Setup prints these steps when it finds WSL
without systemd.

What in-user mode does and does not stop is in
[the threat model](../security/threat-model.md#without-the-broker).

## Install

The guided `keylatch setup` offers this step at the end ("Install the system broker? It moves keys out of your account [Y/n]", default Yes) and runs it through `sudo`. Without systemd or sudo it prints the command below and continues. `keylatch setup --broker=yes` installs without asking, `--broker=no` skips the offer.

From the `.deb` or `.rpm` package, or from the release archive, run once:

```bash
sudo keylatch setup broker
```

The units run `/usr/bin/keylatchd` and `/usr/bin/keylatch`, which the packages own, so setup copies no programs on Linux. A `keylatch` from Linuxbrew or an archive outside `/usr/bin` cannot install the broker: use the deb or rpm package, or put the programs in `/usr/bin` yourself, owned by root. It creates the `keylatch` system user, places the `keylatchd` service and socket units and the polkit policy (a package already ships them), seals a fresh device root with `systemd-creds encrypt --with-key=auto` and starts `keylatchd.socket`. The device root is sealed to the TPM2 plus the host key when the machine has a TPM, and to the host key alone otherwise; `keylatch doctor` warns "no TPM binding" in the second case. The command never replaces an existing root, because every key is wrapped by it.

Check the result:

```bash
keylatch broker status --json
keylatch doctor
```

## Adopt your existing secrets

```bash
keylatch broker adopt
```

Adopt reads the secrets, policy and audit position of your in-user install and sends them to the daemon. The daemon shows you a polkit prompt describing exactly what moves; approving it is the proof of presence. Then:

1. every secret is stored in the daemon and read back, and the daemon answers with a keyed hash of each value, which Keylatch compares with its own;
2. your policy is signed by the daemon (a second prompt);
3. your in-user gateway tokens are revoked;
4. only after all of that matched, your in-user key material (the vault identity, `keyring.json`, `signing.key`, `audit-salt`) is overwritten and removed.

If any hash differs, nothing of your in-user install is touched. Every upstream key that sat in your account is listed afterwards, and `keylatch doctor` keeps listing it as **rotate recommended**: a process of your account could have read it before the move. Rotate each one at its provider and store the new value with `keylatch connection add <path>`; `set` resolves the same shorthand paths it does in in-user mode.

## Day to day

The commands you know keep working; they go through the daemon and open no key file.

```bash
keylatch connection add openai.api_key
keylatch run openai -- ./script.sh
keylatch config restore ./policy.d
keylatch audit tail --json
keylatch run --agent claude-code
```

- `connection add`, `policy allow`, `policy deny` and `config restore` change policy or secrets, so the daemon asks for presence first. The text in the prompt is built by the daemon from the request, not supplied by the client, and the proof is bound to that request: it works once, within 60 seconds, for that request only.
- `run`, `run --action`, `connection list`, `connection show`, `doctor`, `policy explain` and `policy check` are served by the daemon. The broker never returns a stored value to the CLI.
- `audit tail`, `audit verify` and `audit export` go through the daemon, because the log and its keys belong to the `keylatch` account. A person sees their own events: `audit tail` (with `-n`, `--json`, `--since` and `-f`) and `audit export` show those. An agent process cannot read the trail and is refused, because the log would tell it which prompts you approved and which signals classified it. Reads are limited to about two a second per user, and the daemon runs one scan at a time; a read over the limit is answered "busy, try again" and `tail -f` retries on its own. They show you your own events: those the daemon recorded for your user id. The daemon takes the id from the socket, never from the request, so you cannot ask for another user's events. Events of the daemon itself, such as a key rotation, and events recorded before the broker stamped them with a user id belong to no user and are never shown. A request returns at most the newest 1000 events and says so when it cuts the answer short. `audit verify` checks the chain in the daemon (the chain, not the event bodies) and prints "audit chain verified" or the line where it fails, with no counts or events, and it does not take `--anchor`. `audit export --prune` is refused: the daemon prunes its own log, a user cannot.
- `run --agent` registers a new agent session with the daemon and starts the harness in a transient systemd scope, `keylatch-agent-<id>.scope`. The daemon classifies every process in that scope as an agent from its control group alone, so clearing the environment does not hide it. A process that leaves the scope (for example with `systemd-run --user --scope`) is classified as `host`, never `human` or `service`.

If the broker socket exists but the daemon does not answer, Keylatch says so and stops. It does not fall back to local key files, which are not where the keys are any more.

## Rotate

```bash
keylatch config keys rotate
```

Replaces the broker master key after a presence prompt. Every wrapped key and every stored data key is rewrapped; no stored value is re-encrypted. If the daemon is interrupted in the middle, it finishes the rotation when it starts.

The broker store retains encrypted previous versions when a value changes. Key rotation includes those versions, and deleting a secret removes its history. Versions overwritten before history retention was added cannot be recovered. Sync rotation uses the preceding stored version for rollback. Retaining history does not revoke an old credential at its provider.

## Go back

```bash
keylatch broker uninstall --export
```

After a presence prompt, copies every secret the broker holds for you into an in-user install (creating one if you have none). The broker keeps its copy.

## Upgrade and remove

Install the new `keylatch` and `keylatchd` first (your package manager, or the archive into `/usr/bin`), then upgrade the broker to match:

```bash
sudo keylatch broker upgrade
```

The command rewrites the unit files from this CLI, keeps `/etc/keylatch/root.cred` and `/var/lib/keylatch`, restarts `keylatchd.service` and `keylatch-sandbox.service` (the helper runs the same binary; contained runs under way end). It then runs `--version` of the program named by `ExecStart` in the broker's unit, with no socket involved, and fails if that is not the CLI's version: the installed `keylatchd` is still the old one. Last it asks the broker for its status as the account that ran `sudo`, because the broker refuses root (as plain root without `SUDO_UID` it says to run `keylatch broker status` yourself); a version-skew reply fails at once. The broker applies its own state migrations when it starts. The upgrade never goes through the broker's socket, so it works when the broker's version no longer matches the CLI's, which is when you need it ([compatibility](../compatibility.md)). A broker that is not installed is not installed by this command: run `sudo keylatch setup broker`.

```bash
sudo keylatch broker uninstall
```

stops and disables the sockets and services and keeps the unit files, the `keylatch` account, the device root and `/var/lib/keylatch`, so `sudo keylatch setup broker` brings the same broker back. To remove everything:

```bash
keylatch broker uninstall --export   # first, as yourself, if you want the secrets back in your account
sudo keylatch broker uninstall --purge
```

`--purge` asks for confirmation on a terminal and refuses without one. For scripts and CI, `sudo keylatch broker uninstall --purge --yes` skips the question; it is refused in an AI session. It stops and removes the units, the sandbox helper's units and the polkit policy, deletes `/var/lib/keylatch` (keys, secrets, audit log) and `/etc/keylatch` (the sealed device root), the socket directories `/run/keylatch` and `/run/keylatch-sandbox`, and the `keylatch` user and group, and prints each item as removed or missing. Files a package owns (checked with `dpkg -S` and `rpm -qf`: the unit files, the polkit policy and the sysusers entry) are reported as kept and stay for the package manager to remove. The `keylatch` user and group are deleted only when they are system accounts that the install made (a system id and its description or sysusers entry); anything else is reported as kept. It ends with a scan of what is left and fails if anything is; run it again to finish after a failure. The secrets in the broker are gone with it: see [recovering the broker](recovery.md).

## How it protects

| Piece | What it does |
|---|---|
| Socket and peer identity | `/run/keylatch/broker.sock` accepts any local user. The daemon reads the peer's uid, pid and a pidfd from the kernel (`SO_PEERCRED`, `SO_PEERPIDFD`), the process start time and its cgroup. It checks the pidfd again before acting, so a request from a recycled PID is refused. |
| Per-user partitions | Each user has `/var/lib/keylatch/users/<uid>/` with its own store, policy and control server. Data keys are authenticated with partition, path and version, so a record copied into another user's directory does not open. |
| Key hierarchy | A device root handed over by systemd wraps one broker master key. Store keys, audit keys and the token key derive from it with HKDF; the signing keys are random and stored wrapped by it. Key pages are locked in memory. |
| Presence | The daemon asks polkit (`dev.keylatch.privileged`, `auth_self`, never retained) with the calling process as the subject. A proof is bound to the request digest, valid 60 seconds and single use. A raw client that skips the prompt gets a refusal. An agent session cannot even ask. |
| Signed policy | Accepted policy is stored with an Ed25519 signature and the digest of the presence proof. A file edited afterwards, or added, is ignored: the daemon denies and records a `security.block` event. |
| Hardening | The unit runs as `keylatch` with a strict filesystem view, no capabilities, a system call filter and no write-and-execute memory; the process is not dumpable and has no core dumps. `systemd-analyze security keylatchd.service` scores below 2.0. |
| Sandbox helper | `keylatch-sandbox.service` starts each contained run as the user it is for. It runs as root with `CAP_SETUID` and `CAP_SETGID` only, reads the user's uid from the user's own connection, refuses root, system accounts and the broker's account, and holds no key, credential or store. Its socket is `0660` for the `keylatch` group, and it checks the peer's uid itself. It allows only the namespaces and system calls a sandbox needs. The `systemd-analyze security` score of this unit is higher than the broker's by design. |

## Why the wire protocol is not gRPC

The broker speaks the control socket's JSON frames, extended with the broker operations. The socket is local, the kernel identifies the peer, and every frame is size-bounded, strictly decoded and fuzzed (`FuzzBrokerRequest`, `FuzzControlFrame`). gRPC would add a code-generation step and a second framing for no gain in security, and the thin client already speaks the JSON protocol. If a future need requires gRPC, it replaces the framing, not the operations.

## Limits of this release

- The `file` backend's metadata flags on `connection add` (`--expires-at`, and so on) are not stored by the broker; the command refuses them instead of dropping them.
- Secrets reach a command through `run` (the daemon hosts a gateway for each partition and issues the session token) and through the commands the daemon runs for the user (`run --action`, `connection list`, `connection show`, `policy explain`, `doctor`). Those run as the `keylatch` user against the partition's configuration and read the partition's store over a descriptor the daemon passes them; they can read and list, never write. In the CLI, `connection add`, `connection remove` and deletes write through the daemon's presence-gated operations, and stored values are never returned to the CLI process, so `connection add` skips its live test.
- The broker decides every run against the partition's signed policy with the same policy engine the in-user daemon uses. It serves the `gateway`, `placeholder` (placeholders), `adapter` (protocol adapters) and `contained` (a sandbox that holds placeholders) runtimes. The contained sandbox is started as you, not as the `keylatch` account, by a second socket-activated unit, `keylatch-sandbox.service`: it runs as root with only the capabilities to switch accounts, reads who you are from your own connection to the broker, and holds no key, so the broker's unit keeps all of its hardening. A project in your home directory works, and the sandbox opens nothing you could not; the project must be owned by you, and a project outside `/home` is read-only to the sandbox, and a project in `/tmp` is not visible to a run under the broker (the helper has a `/tmp` of its own), so keep projects under `/home`. A compromised helper is root without the capability to override file permissions in a restricted view: it can still write the root-owned files under `/home`, and nothing it owns elsewhere. One user's runs share the unit's task and memory cap with everyone else's, so they can starve the others'. Cgroup limits are not applied, and it needs unprivileged user namespaces like the in-user runtime (`keylatch doctor --sandbox`); see [the contained runtime](../contained-runtime.md). The egress proxy reaches public hosts only, like the swap proxy.
- The swap proxy and the protocol adapters run in the broker account. The real value and the session CA key stay in the broker's memory; the child holds a placeholder and trusts the session CA certificate only. Each run's proxy is reached through a loopback listener the client opens on its own free port, so runs can overlap.
- A host caller (a process outside any agent scope) is not a human to the broker, and the default policy denies it. To use `placeholder` or `adapter` under the broker, run `keylatch policy allow <connection> --as host --runtime placeholder` (or `adapter`). It edits the broker's signed policy and asks for your presence. `keylatch broker adopt` prints the command for each adopted connection that has no host rule (run it only for connections you use from your own shell), and a refused host run names it. A refused agent run points at `keylatch policy check <connection> --as agent` instead.
- `placeholder` and `adapter` under the broker reach public hosts only. The broker dials from its own account and refuses loopback, private, link-local, metadata and carrier-grade NAT addresses, so a database or API on the same machine or a private network cannot be a target. Use the in-user daemon for those.
- Credentials that Keylatch mints at use time (a GitHub App installation token, for example) are not served by the `placeholder` runtime through the broker.
- The broker serves ordinary accounts, UIDs 1000 to 60000. Root and system accounts are refused.
- Presence uses polkit. A FIDO2 security-key path is not part of this release.
- Root on the host, and a compromised daemon, are outside the model: the daemon is the trusted computing base.
- macOS and Windows have their own broker; see [the macOS and Windows guide](broker-macos-windows.md).
