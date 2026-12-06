---
title: Residual risk
description: What Keylatch protects and what it leaves open on Linux, macOS and Windows, with and without the system broker.
---

# Residual risk

Keylatch makes a leak harder. With the system broker it also puts the keys out of reach of your own account. This page says, per platform, what holds and what does not. It is the statement to rely on; the README, [Security](../security.md) and the [threat model](threat-model.md) link here instead of repeating it. [Known limitations](../known-limitations.md) lists what is not proven.

## With the system broker, on every platform

The keys, the secret store, the policy and the audit log belong to the broker's service account: `keylatch` on Linux, `_keylatch` on macOS and `NT SERVICE\keylatch` on Windows. A process running as you cannot read them, forge gateway tokens or rewrite the audit chain.

- In `gateway`, `placeholder` and `adapter` modes the real value never enters a process that runs as you. The child holds a gateway token, a placeholder, or a local endpoint.
- In `contained` mode the sandbox holds placeholders only, on every platform. The broker's egress side substitutes the real value toward the connection's bound hosts and in its bound positions only. Contained runs go through the broker as the calling user: a helper starts the sandbox as you, and the broker's state is never mounted in it.
- A human-only action needs a presence proof from the person at the machine. The broker never classifies a caller as `human`, so an agent that hides, or that escapes its scope, is `host`, which gets no human-only action without presence.
- **A compromised broker can start a run as any user it currently serves**, with paths of its choosing, within the launcher's own checks: the user's permissions, project ownership, and placeholders only. The helper that starts the sandbox takes who the run is for from the caller's own connection and trusts the broker no further than the broker's own users.
- Root or an administrator on the host, a compromised broker and kernel bugs are outside the model. The broker is the trusted computing base.

## Without the system broker

Keylatch runs in-user mode. It makes a leak harder, not impossible.

- A process running as you can read Keylatch's files, and the unlocked OS keychain or the signed-in `op` or `bw` session. Reading the gateway signing key, the token store and the audit salt lets it forge gateway tokens, widen a stored token's use and recompute the audit chain. An agent that does that is not stopped by Keylatch.
- `minted` runs are always served this way, even when the broker is installed: the broker refuses minted fields, and the in-user `keylatchd serve` runs them. The child holds only a placeholder, so a process that reads the child learns no token, but the connection's secret is in your own vault and none of the broker's protection applies to it. `minted` refuses AWS and HashiCorp Vault.
- The gateway and `keylatchd` run as you, so the claim that a real value stays out of reach holds only for the child process the mode starts, not for other processes of yours.
- The denies that `keylatch setup agent` writes into a harness hold only while the agent stays inside the harness's own sandbox.
- Presence checks that no agent harness is an ancestor of the process and that stdin and stderr are terminals. An agent that opens a pseudo-terminal through a process tree that hides the harness can answer the prompt; against a determined same-user agent this is friction, not a boundary. The operating system's prompt (polkit, the macOS authorization dialog, Windows Hello) closes that where it is installed and the agent cannot drive it.
- `keylatch broker adopt` moves the secrets into the broker, and every upstream key that sat in your account is listed as **rotate recommended**: a process of your account could have read it before the move.

A contained run without the broker holds placeholders only as well. The user's own processes may still read the sandbox (see each platform). The leak scan is a backstop, not the control.

## Linux

**With the broker.** The broker runs as the `keylatch` account under systemd, with a strict filesystem view, no capabilities, a system call filter, locked key memory and a process that is not dumpable. Presence is polkit: your own password, asked every time through the desktop's authentication dialog and bound to the process that asked; a host without polkit refuses privileged requests rather than accepting a terminal answer. An agent started with `keylatch run --agent` runs in a transient systemd scope, and every process whose control group is inside it is classified as an agent. The broker also pins the launcher, so a process that descends from it or was seen as an agent stays one after it leaves the scope; one that was never tied to the session is `host`. If the broker cannot read other users' processes (`hidepid`), no ancestry can be proven, and every process of a user with a launched session is treated as an agent.

Contained runs start through `keylatch-sandbox.service`, which runs as root with only `CAP_SETUID` and `CAP_SETGID`. A compromised helper is root without the capability to override file permissions, in a restricted view of the filesystem. The view is read-only except `/home`, so a project must be under `/home`, and a project in `/tmp` is not visible to a run under the broker. The helper has no per-run limits: its unit caps tasks (`TasksMax=8192`) and memory (`MemoryMax=75%`) for all users' runs together, so one user's runs can starve another's. Another account gets no ptrace attach and no `/proc/<pid>/{environ,mem,maps}` of a run, and the helper's socket is closed to your user. Your own other processes can attach to the run's processes at every `kernel.yama.ptrace_scope`, because you own the sandbox's user namespace; they find placeholders, the decoys, the CA bundle, whatever the command computed and, while the run lasts, the egress connection, which opens connections only to the bound hosts. They cannot read the credential. `keylatch doctor` reports `kernel.yama.ptrace_scope`.

**Without the broker.** Everything is in your account. The Secret Service keyring is readable by other processes running as you while it is unlocked. The sandbox is started by your own daemon; per-run cgroup limits apply when the host delegates the controllers.

**Without systemd** (Alpine with OpenRC, Void with runit, most containers) and on WSL2 without systemd, the broker cannot run. Keylatch runs in in-user mode there, and `keylatch setup` says so.

## macOS

**With the broker.** The broker runs as `_keylatch` as LaunchDaemons. Presence is the system authorization dialog (password or Touch ID), started by a root helper inside your session on an authorization that exists only in that prompt, so no program of yours can answer it. Over SSH, with no login session, the request is refused. The device root is a file that only `_keylatch` can read.

The broker classifies callers by public process ancestry: a process that descends from the launcher is an agent, a process whose walk reaches your terminal or shell is yours, and lost lineage counts as agent. A process that the agent gets one of your long-lived processes to start (`osascript` telling Terminal to run a command, `open -a Terminal`, `tmux new-window`, keystrokes into a tty) is classified as yours. That removes only the agent label, never a presence check. A child that an agent detaches by forking twice counts as an agent of your first session. There is no Endpoint Security extension in this release.

Contained runs use a Seatbelt profile and are started as you by the `dev.keylatch.sandbox` helper. Any process of yours can read the placeholder from the kernel's argument vector. There are no memory or process limits; a run ends at its timeout. The end of a run finds its processes by parentage, process group and an environment marker, scanning every 20 ms: a process that is forked, orphaned, leaves its group and re-executes with a cleared environment inside one scan is not found.

**Without the broker.** The macOS Keychain is readable by other processes of yours while it is unlocked. Another program that reads an item triggers a prompt that names that program, and **Always Allow** removes the protection for it. The release builds are unsigned, so after an upgrade the Keychain asks again for access to Keylatch's items (`keylatch doctor --fix` clears it), and the prompt does not stop a process of yours that starts `keylatch` itself or injects code into it.

## Windows

**With the broker.** The broker runs as `NT SERVICE\keylatch`. Presence is your account password typed into a prompt that the system owns on the secure desktop and checked by the service, or Windows Hello. No program running as you sees the password. A Hello dialog does not show the operation, and any program running as you can ask for a gesture, so approve one only when you started the operation yourself. An account with a blank password cannot be checked, and privileged operations report that presence is unavailable for it.

`keylatch run --agent` puts the harness in a job object that allows no breakaway. A process that the agent starts through WMI, Task Scheduler or COM is created by a system service, lies outside the job and counts as `host`. Unsigned builds do not run where Smart App Control is enforcing, and `keylatch doctor` reports its state.

Contained runs use an AppContainer inside a job object, started with your token by the `keylatch-sandbox` service. The child's process is closed to your other processes. The job caps memory at 4 GiB per process and for the run as a whole, and at 1024 processes. The AppContainer's loopback exemption is machine-wide while a run is active. A link in a directory on the path to a file is not covered by the leak scan.

**Without the broker.** The Credential Manager is readable by other processes running as you. The sandbox is started by your own daemon.

## The leak scan after a contained run

Under the broker the process that starts the sandbox as you scans the project afterwards, because the broker cannot read your project. The broker sends only 32-bit keyed tags of the first 16 bytes of each variant of each secret, and confirms candidates itself. The launcher makes itself undebuggable before it receives them (`PR_SET_DUMPABLE` on Linux, `PT_DENY_ATTACH` on macOS). A scan that cannot finish is not reported clean: when part of the project cannot be read after the run (a directory the command made unreadable, say), or the scan stops at its limits, the run exits 3. Only a project that could not be recorded before the run starts the run with a warning on standard error that its files are not scanned. Because the scan runs as you, a process of yours that defeats the undebuggable protection can suppress or falsify its report, and learns linear tags, so a value of 16 bytes or fewer, or one guessable in about 2^32 tries, is as good as given. The scan is a backstop to the child holding only placeholders. It does not make a value secret from the destination host, which receives it.
