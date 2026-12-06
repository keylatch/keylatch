---
title: The system broker
description: What the system broker adds on Linux, macOS and Windows, how to choose it, and how to upgrade and remove it.
---

# The system broker

The system broker is a service that runs under its own operating system account. With it installed, the keys, the secret store, the policy and the audit log belong to that account, and a process running as you cannot read them, forge gateway tokens or rewrite the audit chain. Agents get capabilities, never keys.

Without the broker, Keylatch runs in **in-user mode**: the same commands, with everything in your account. That makes a leak harder, not impossible: a process running as you can read Keylatch's files and the unlocked OS keychain. `keylatch doctor` says which mode is active, and warns while you are in in-user mode on a machine where the broker could run. [Residual risk](../security/residual-risk.md) says what each platform protects with and without it.

## What it adds

| | Without the broker | With the broker |
|---|---|---|
| Keys, secret store, policy, audit log | In your account | In the broker's account |
| A process running as you | Can read them and recompute the audit chain | Cannot |
| Privileged changes (storing a secret, changing policy, rotating keys) | An interactive terminal that no agent harness owns, plus the platform prompt where one is installed | A presence check by the operating system that the broker verifies itself |
| `gateway`, `placeholder` and `adapter` runs | The real value is in a process you own | The real value never enters a process that runs as you |
| `contained` runs | The sandbox is started by your own daemon | A helper starts the sandbox as you, and the egress side runs in the broker's account |
| Audit log | Readable and writable by you | You read your own events through the broker, and cannot rewrite them |

Policy, [modes](../runtime-modes.md) and the commands are the same either way.

## Choose it

Install the broker where it can run. `keylatch setup` offers it as step three. `--broker=yes` installs without asking, `--broker=no` skips it, and `--broker=auto` (the default) asks a person and otherwise prints the command to run later. `--broker=yes` needs a terminal and is refused in an agent session.

```bash
sudo keylatch setup broker   # Linux and macOS
keylatch setup broker        # Windows, in an elevated terminal
keylatch broker status
keylatch doctor
```

| | Linux | macOS | Windows |
|---|---|---|---|
| Runs as | `keylatch` account, `keylatchd.service` (systemd) | `_keylatch` account, LaunchDaemon `dev.keylatch.broker` | `NT SERVICE\keylatch` |
| Presence check | polkit: your own password, asked through the desktop's authentication dialog | The system authorization dialog: your password or Touch ID | Windows Hello, or your password on the secure desktop |
| Elevation to install | `sudo` | `sudo` | An elevated terminal; the guided setup asks through a UAC prompt |
| Guide | [Linux](broker-linux.md) | [macOS](broker-macos.md) | [Windows](broker-windows.md) |

Where the broker cannot run, `keylatch setup` says why and finishes in in-user mode. That is the case on Linux without systemd as the running init (Alpine with OpenRC, Void with runit, most containers) and on WSL2 without systemd. The Linux guide has the steps for WSL2.

After the broker is installed, `keylatch broker adopt` moves your existing secrets, policy and audit position into it and lists every upstream key that sat in your account as **rotate recommended**, because a process of your account could have read it before the move.

## Version skew

The CLI and the broker must match within a minor version. A broker older than the CLI answers with both versions and the command that fixes it: `sudo keylatch broker upgrade` (an elevated terminal on Windows). A broker newer than the CLI tells you to upgrade the CLI. See [Compatibility](../compatibility.md).

## Upgrade

Install the new `keylatch` and `keylatchd` first, with your package manager or from the archive, then bring the broker to the same version:

```bash
sudo keylatch broker upgrade
```

The command rewrites the service files from this CLI, keeps the device root and the state, restarts the broker and the sandbox helper, and checks that the broker answers with this CLI's version. It never goes through the broker's socket, so it works when the versions no longer match. It does not install a broker that is not installed.

## Uninstall

```bash
sudo keylatch broker uninstall
keylatch broker uninstall --export
sudo keylatch broker uninstall --purge
```

- `uninstall` stops the broker and removes its service. The keys, secrets, audit log, device root and account stay, so `setup broker` brings the same broker back.
- `uninstall --export` first copies every secret the broker holds for you into an in-user install, so Keylatch keeps working without it.
- `uninstall --purge` removes everything the broker made: the service and its helpers, the account, the state directory with the keys, secrets and audit log, the sealed device root and the sockets. It asks for confirmation on a terminal and refuses without one; `--purge --yes` skips the question for scripts and is refused in an agent session. It reports each item as removed, missing or kept, ends with a scan, and fails if anything of the broker is left; run it again to finish. The secrets in the broker are gone with it: export them first or recover from your vault ([recovery](recovery.md)).

## Related

- [Service credentials](service-credentials.md) and [machine credentials](machine-credentials.md): giving a long-running service or a remote machine a connection through the broker.
- [Audit log](../reference/audit-log.md): reading your events through the broker.
- [Daemon socket](../daemon-socket.md): how the broker identifies its callers.
