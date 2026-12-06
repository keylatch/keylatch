---
title: The broker on macOS
description: Install the system broker as LaunchDaemons on macOS, see how presence and classification work, adopt your secrets, upgrade and remove it.
---

# The broker on macOS

On macOS the system broker runs as the hidden account `_keylatch`. The keys, the secret store, the policy and the audit log belong to that account, and a process running as you cannot read them. This guide covers what is specific to macOS; [the system broker](broker.md) explains what the broker adds, and [the Linux guide](broker-linux.md) explains adopting, rotating and going back, which behave the same here. macOS 13.0 or later is required.

## What you need

| | |
|---|---|
| Service | LaunchDaemon `dev.keylatch.broker` running as `_keylatch` |
| Endpoint | The Unix socket `/var/run/dev.keylatch.broker.sock`, made by launchd and handed to the daemon. The `_keylatch` account cannot write `/var/run`, so it cannot replace the socket. |
| State | `/var/db/keylatch`. The daemon's log is `/var/log/keylatch-broker.log`, which belongs to `_keylatch` (launchd opens it as that account) in `/var/log`, which is root's, so the account can write its log but cannot replace it. |
| Device root | A file in the state directory that only `_keylatch` can read |
| Presence | The system authorization dialog: your password or Touch ID |
| Install rights | root |

## Install

The guided `keylatch setup` offers this step ("Install the system broker? It moves keys out of your account"), and runs it through `sudo`. Where that is not possible it prints the command and continues. `keylatch setup --broker=yes` installs without asking and `--broker=no` skips the offer. From the release package or a Homebrew install, run once:

```bash
sudo keylatch setup broker
keylatch broker status --json
keylatch doctor
```

The install creates the `_keylatch` account in the service id range, the state directory, a fresh device root, and the `dev.keylatch.presence` right in `authorizationdb`. It writes three root-owned property lists in `/Library/LaunchDaemons` and loads them with `launchctl`: `dev.keylatch.broker.plist` for the daemon, `dev.keylatch.authz.plist` for a root helper that evaluates the presence right, and `dev.keylatch.sandbox.plist` for the sandbox helper. Nothing runs in your login session. The services run the programs in `/usr/local/libexec/keylatch`, and the install refuses to continue when `keylatch` or `keylatchd` in that directory, or a directory above it, is not owned by root and closed to other writers, because the sandbox helper runs that program as root. It never replaces a device root, because every key is wrapped by it, and running it again keeps everything that exists.

### Installing from Homebrew

A Homebrew install is owned by your account, so the install first copies the running `keylatch` and the `keylatchd` beside it into `/usr/local/libexec/keylatch`, and `keylatch` into `/usr/local/bin` (skipped when that directory is not root's, as with Homebrew on an Intel Mac). The install prints one line naming where they went.

- Before it writes anything it checks that `/usr/local/libexec/keylatch` (or, when it has to be made, the directory above it) and every directory up to `/` belong to root and cannot be written by a group or by others, and stops if not. The `/usr/local/bin` copy is skipped on the same test.
- It does not overwrite programs a package put in `/usr/local/libexec/keylatch`: it stops and says to run that install's own `/usr/local/bin/keylatch`.
- The copies belong to `root:wheel` at mode `0755`, set on the open file before it is renamed into place. Each program is read once, hashed, written to a new file, synced, renamed over the target and read back; a copy that does not read back as the bytes that were hashed is removed and the install stops. A source that is not a regular file is refused.
- The copy of `keylatchd` is run with `--version` from the root-owned file, and the install stops unless it reports the version of the running `keylatch` (a development build is not compared). Nothing is copied when the running `keylatch` is already one of the copies, as after a package install.

`sudo` already runs the `keylatch` you started as root, and whoever can change the `keylatchd` beside it can change `keylatch` too, so copying adds nothing to what an install from your folder already grants for its length. What it ends is a service that keeps running a program from a folder your account can write.

The device root is a file, so the install does not depend on the build being code-signed. If a broker kept its device root in the System keychain, `keylatch setup broker` moves it into the root file. When the keychain refuses to hand it over, the install stops, prints the command that moves it, and never creates a second root.

## How presence is checked

Privileged changes (storing a secret, importing policy, adopting, rotating) need proof that a person is at the machine.

The broker shows the system's own authorization dialog in your login session, naming the program that asked and the operation. It needs the password of the account at the console, or Touch ID, every time, and remembers nothing. A program running as you cannot answer it: a root helper of the broker starts the prompt inside your session, on an authorization that exists only in that prompt, so nothing a program of yours holds or has open can be taken for your answer. Over SSH, with no login session to show the dialog, the request is refused. Each proof is bound to the digest of one request, is valid for 60 seconds and works once. A user who declines or leaves unanswered three prompts in a row gets no further prompt for five minutes.

## How callers are classified

The broker reads the connecting process from the socket (`LOCAL_PEERPID`, the audit token with its PID version) and its start time, so a recycled process id is refused. It classifies a caller by public process ancestry, checking pid, start time and PID version at every step.

- A process that descends from the launcher of `keylatch run --agent` is an agent.
- A process whose walk reaches an ancestor of the launcher, such as your terminal or shell, is yours.
- Lost lineage, such as a process reparented to `launchd` or a read that failed, counts as agent.

What this does not stop: a process that the agent gets one of your long-lived processes to start (`osascript` telling Terminal to run a command, `open -a Terminal`, `tmux new-window`, keystrokes into a tty) is classified as yours. That removes only the agent label, never a presence check. A child that an agent detaches by forking twice is moved to `launchd` and counts as an agent of your first session, and so does one of your own background processes that was started that way. There is no Endpoint Security extension in this release; classification uses the process table only. Accounts in the service id range (300 to 399) are served the release of a service credential and nothing else; people's accounts are served from id 501 up to 60000.

## Adopt your existing secrets

```bash
keylatch broker adopt
```

Adopt moves your in-user secrets, policy and audit position into the broker exactly as on Linux, and asks for presence as above. Every upstream key that sat in your account is listed afterwards and stays marked **rotate recommended** in `keylatch doctor`.

## Upgrade and remove

Install the new Keylatch package first, then bring the broker to the same version:

```bash
sudo keylatch broker upgrade
```

After `brew upgrade` run it through Homebrew's own program, so that an older copy in `/usr/local/bin` that comes first on your `PATH` is not the one that runs:

```bash
sudo "$(brew --prefix)/bin/keylatch" broker upgrade
```

The upgrade copies the new programs over the copies in `/usr/local/libexec/keylatch`, as the install does. The command rewrites the property lists from this CLI, keeps the device root and the state, restarts the broker and the sandbox helper, runs `--version` of the program the property list executes, and fails if it is not this CLI's version. Last it asks the broker for its status as the account that ran `sudo`.
`keylatch broker uninstall` unloads the jobs and removes their property lists, sockets and the presence right, and keeps the device root, the state and the `_keylatch` account. `keylatch broker uninstall --purge` removes everything, after a confirmation on a terminal; `--purge --yes` skips the question and is refused in an agent session, without root, and together with `--export`.

```bash
sudo keylatch broker uninstall --purge --yes
```

It removes the three jobs with their property lists and sockets, the program copies the install made (a `.copied-by-keylatch-setup` note in their directory lists them; only the names it lists are removed, and `/usr/local/bin/keylatch` only if it lists that one; programs a package put there are left to the package manager), the broker's log, the `dev.keylatch.presence` right, the `_keylatch` user and group, the accounts of enrolled services, `/var/db/keylatch` (keys, secrets, audit log, device root), orphaned `dev.keylatch.svc.*` property lists and a device root an earlier build left in the System keychain. An account is deleted only when it is the one the install made: `_keylatch` must have an id in the service range 300 to 399 and the description the install gives it, and a `_kl_svc_` account must also be named as `UserName` by its `dev.keylatch.svc.*` property list. Anything else is reported as kept. The output lists each item as removed, missing or kept, ends with a scan, and fails if anything is left. The secrets in the broker are gone with it: see [recovering the broker](recovery.md).

## How it protects

| Piece | What it does |
|---|---|
| Peer identity | The audit token and process start time of each caller; the code identity and parent are recorded. |
| Endpoint trust | The client refuses a socket owned by any account except you, root or `_keylatch`. |
| Per-user partitions | One partition per user id. |
| Device root | A file only `_keylatch` can read, mode 0400. |
| Presence | The system authorization dialog, evaluated by a root helper. |

Policy signing, the key hierarchy, the secret store and the audit log are shared with the other platforms. `keylatch audit tail`, `audit verify` and `audit export` go through the broker and show you only your own events; see [Audit log](../reference/audit-log.md).

## Service credentials

A background service gets its connection from the broker through a hidden account of its own and a LaunchDaemon that Keylatch creates; the broker pins the program and its code requirement. See [Service credentials](service-credentials.md#macos-hidden-service-accounts).

## Contained runs under the broker

Under the broker the Seatbelt sandbox is started **as you**, not as `_keylatch`. A second LaunchDaemon, `dev.keylatch.sandbox`, starts a root helper on demand behind the socket `/var/run/dev.keylatch.sandbox.sock`, which belongs to root and the `_keylatch` group at mode `0660`, so no other account can open it. The helper reads who you are from your own connection to the broker, never from the request. It refuses root, accounts below 500, the broker's own account and accounts it does not know, and it switches to your account before it builds anything. The sandbox holds placeholders only, and opens only what you could open: the project must be a directory you own, the broker's state is never mounted, and a project in your home works. The forwarder that carries the sandbox's traffic stays in the broker, behind the run's own password. `keylatch doctor` reports the helper's socket as `broker.sandbox_helper`.

The helper reads the account database through the C library, so it needs a cgo build, as the release builds are. The macOS sandbox profile allows only the mach services a command-line tool needs; a tool that needs another system service fails inside the sandbox. Terminal runs are not available in contained mode on macOS. There are no memory or process limits; a run ends at its timeout. See [Contained mode](../modes/contained.md).

## Limits

- The `placeholder` mode does not put the command in a sandbox on macOS. The command can reach the network directly, but it holds only placeholders, so nothing it sends carries the credential. Use contained mode when the command must not reach the network on its own.
- Socket activation is a systemd feature. The macOS daemon opens its own endpoint, handed over by launchd.
- Root on the host and a compromised broker are outside the model: the broker is the trusted computing base.
