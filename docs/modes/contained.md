---
title: Contained mode
description: Run a command in a Keylatch sandbox that holds placeholders, for tools that need the credential in their own process.
---

# Contained mode

Contained mode runs a command inside a Keylatch sandbox that holds a placeholder for the secret, never the value. The daemon's egress side swaps the real value in, only toward the hosts and in the request positions the connection binds it to. The daemon, not your client, starts the command. The client relays the terminal or the standard streams over the control socket and never sees the value.

```bash
keylatch run --runtime contained stripe -- pnpm test
keylatch doctor --sandbox
```

Use it when a command must not reach the network, the host's files or other processes except as the sandbox allows. It is a last resort: it runs only with `--runtime contained`, under policy and approval, and is never selected automatically. A connection with no host bindings cannot run contained, because there is nothing to substitute the value into. A tool that needs the value in its own process (request signing or verification, certificate pinning) cannot run contained either; Keylatch refuses it before approval.

## The sandbox on each OS

| | In-user daemon | Under the system broker |
|---|---|---|
| Linux | User, mount, PID, IPC, UTS, cgroup and network namespaces; private root; Landlock; seccomp; empty capability sets and `no_new_privs`; per-run cgroup limits when the host delegates the controllers | The same sandbox, started as the calling user by the `keylatch-sandbox` helper |
| macOS | A Seatbelt profile (`sandbox-exec`) | The same profile, started as the calling user by the `dev.keylatch.sandbox` helper |
| Windows | An AppContainer inside a job object | The same, started with the calling user's token by the `keylatch-sandbox` service |

On Linux the sandbox's init is the `keylatch` binary itself, and the child is PID 2 of its own PID namespace. It sees a private root: read-only `/usr`, `/bin`, `/lib*`, a small part of `/etc` and the project directory read-write, with private `/tmp`, `$HOME`, `/run` and `/dev`. Keylatch state, `~/.ssh`, cloud credentials, browser profiles, agent configuration and the D-Bus socket are not mounted. seccomp refuses `ptrace`, `process_vm_readv/writev`, `keyctl`, `bpf`, `perf_event_open`, `mount`, `pivot_root`, `chroot`, `unshare`, `setns`, `io_uring` and similar calls. The network namespace has only `lo`, and a forwarder on `127.0.0.1:3128` connects each connection to the daemon's egress proxy over a Unix socket.

On macOS and Windows there is no network namespace. The forwarder listens on a free loopback port of its own for each run, protected by a per-run proxy password, so overlapping runs do not mix. A process that can read the placeholder can still use the credential toward the bound hosts through that forwarder while the run lasts, but none can obtain the value itself.

The command's environment holds the placeholder and a CA bundle in its private home that adds the run's CA to the system roots. The real value stays in the daemon.

## Under the broker

The system broker serves contained runs to each user from that user's own partition. The egress proxy, the placeholder session and its CA key run in the broker's account, the real value is read into the broker's memory, and the sandbox is started **as the user the run is for**, on Linux, macOS and Windows. The child holds placeholders only, and the kernel applies the user's own permissions to every path the sandbox mounts, so a project in your home works and the sandbox opens nothing you could not.

The sandbox is started by a small helper that holds no key, credential or store:

- **Linux**: `keylatch-sandbox.service`, root with only `CAP_SETUID` and `CAP_SETGID`, serving only the broker's uid over a socket only the broker's group can open. It learns who the run is for from the user's own connection to the broker, never from the request, and refuses uid 0, uids outside the range the broker serves (1000 to 60000) and the broker's own account. Its unit makes its filesystem view minimal: read-only except `/home` (a project in `/tmp` is not visible to a run under the broker) and without root's secrets and the broker's state.
- **macOS**: `dev.keylatch.sandbox`, a root LaunchDaemon behind a socket that belongs to root and the `_keylatch` group at mode `0660`. It serves uids 500 to 60000 and needs a cgo build, as the release builds are.
- **Windows**: `keylatch-sandbox`, an on-demand LocalSystem service that only the `keylatch` service may start or open. It takes a primary copy of the calling process's token and refuses the run unless the token is an ordinary, non-elevated user at most medium integrity.

A compromised broker can still start a run as any user it currently serves, in a project of its choosing, within the limits above: it controls the command, the environment and the project, but not the credentials, caches or home. The helper trusts the broker as far as the broker's own users, and no further. The broker's state directories and sealed credential are refused as a project or a read-only path however they are reached.

Another account gets no ptrace attach and no `/proc/<pid>/{environ,mem,maps}` of a run, and the helper's socket or pipe is closed to the user; the broker's CI suite checks this on all three systems.

## Other processes of the same user

The sandbox holds placeholders only, so what another process of the same user can read from it is a placeholder. That is the protection against such a reader. On Linux the user owns the sandbox's user namespace, so the user's other processes may attach to the run's processes and read their memory at every `kernel.yama.ptrace_scope`. What they find besides placeholders: the decoys, the CA bundle, whatever the command itself has read or computed, and, while the run lasts, the egress connection factory, which opens connections only to the hosts the connection binds. `keylatch doctor` reports `kernel.yama.ptrace_scope` and warns at 0 without the broker, where an account's processes can attach to one another.

On Windows the child's process is closed to the user's other processes. On macOS any process of the same user can read the placeholder from the kernel's argument vector.

## Egress

The egress proxy is the only exit. It allows a destination only when the policy names it: the hosts the connection's template binds the credential to, plus `egress.allow` from the policy. It resolves names itself and dials the address it checked, so a rebinding answer cannot move a connection to an internal address. IP literals, loopback, private, link-local (including the cloud metadata address), shared and multicast ranges are refused unless the policy names them. Every refusal writes an `egress.denied` audit event.

`HTTPS_PROXY`, `HTTP_PROXY`, `ALL_PROXY` and `NODE_USE_ENV_PROXY` point at the forwarder. A tool that ignores them cannot connect.

## Output, files and the leak scan

Standard output and error pass through an exact-value redactor that also catches the base64, base64url, hex, URL-encoded and JSON-escaped forms of every value, across chunk boundaries. After the run, files written under the project are scanned for the same patterns. A hit makes `run` exit 3 and writes a `contained.leak_suspected` audit event with the number of files.

Under the broker the process that starts the sandbox as the user makes the scan, and it is given no value, only keyed tags the broker then checks against the returned bytes. A scan that cannot finish, because a project is too large or the scanner did not report, is not reported clean: the run exits 3 with "the files could not all be scanned for the credential" and the audit record carries `leak_scan: incomplete`. A project that cannot be read at all is a warning on standard error with `leak_scan: unavailable`. The scan runs as you, so a process of yours that can kill or ptrace it can suppress or falsify its report; it is a backstop to the child holding only placeholders, not the control. On Windows a link in a directory on the path to a file is not covered.

A command that holds a value can still encode it in a way no scanner recognizes, for example by XORing it with a constant before printing it. That is why contained mode asks for approval by default.

## Canaries

Every contained run and every placeholder session carries decoys: a `KEYLATCH_CANARY_<PROVIDER>` variable and, in a contained run, honey files in the empty home (`~/.aws/credentials`, `~/.config/gh/hosts.yml`, `~/.npmrc`) whose keys look real and are worthless. Nothing legitimate sends them anywhere. The egress and placeholder proxies look for them, in any common encoding, in the request target, the head and, for plain HTTP and the placeholder proxy's terminated TLS, the body. The first request that carries one is refused, the session is suspended or the run ended, and a `canary.tripped` audit event records the host and where it was seen, never the decoy. A tunnel's contents are opaque, so a decoy inside a pass-through TLS connection is not seen; the target name is.

`keylatch guard scan [path...]` applies the same idea to text: it reports the lines of a file or standard input that hold a known credential format or a Keylatch canary, without printing them, and exits 2 when it finds any. `--redact` writes the text with the findings replaced instead.

## Approval

A human caller runs contained mode under the connection's policy. An agent or host caller needs an approval unless the policy pre-approves the exact command (`approval: auto`). The approval is bound to the argv digest, the mode, the host set and the lifetime; an approval for one run never applies to another. Without an approver the daemon refuses the run and says why.

The daemon opens a signed approval request that carries the plan (connection, mode, caller, project, argv, hosts, lifetime) and prints the token before it starts anything. You run `keylatch policy approvals --approve <token>` in your own terminal, which needs an interactive terminal, shows the plan, asks for presence bound to that plan (the platform prompt where one exists), and then asks for the approver passphrase, which you choose the first time you use `keylatch policy approvals`. With the system broker, the broker's own presence check replaces the passphrase. See [Policy](../policy.md#approvals). Changes that widen what a secret can reach need a person at a terminal even when the caller is a human: creating or widening a custom connection's hosts, and weakening a local-only delivery mode. Narrowing needs nothing.

## Requirements and limits

- **Linux** needs unprivileged user namespaces, Landlock (Linux 5.13 or newer) and seccomp. `keylatch doctor --sandbox` reports each capability and exits 2 when contained mode cannot run, and 1 when only an optional layer (TCP rules, cgroup limits) is missing. It never falls back to an uncontained run. Ubuntu 24.04 and newer restrict unprivileged user namespaces with AppArmor (`kernel.apparmor_restrict_unprivileged_userns`), so the sysctl or a profile must allow them.
- **macOS** uses Seatbelt; **Windows** uses an AppContainer in a job object. Neither has namespaces or seccomp and neither supports terminal runs. On Windows a run executes in session 0, so a program that needs a desktop does not start, and the AppContainer's loopback exemption is machine-wide while a run is active.
- **Resource limits.** Linux in-user runs get per-run cgroup limits when the host delegates the controllers, which `doctor --sandbox` reports as optional. Under the broker on Linux there are no per-run limits: the helper's unit caps tasks (`TasksMax=8192`) and memory (`MemoryMax=75%`) for all runs together. macOS has no memory or process limits; a run ends at its timeout. On Windows the job object caps memory at 4 GiB per process and for the run as a whole, and allows at most 1024 processes at once, both in-user and under the broker.
- **macOS** has no cgroup or subreaper, so the end of a run finds its processes by parentage, process group and an environment marker, scanning every 20 ms. A process that is forked, orphaned, leaves its group and re-executes with a cleared environment inside one scan is not found; the rest of the tree is killed.
- Under the broker on Windows, `keylatch setup broker` registers the `keylatch-sandbox` service; run it again after an upgrade from a release without it.
