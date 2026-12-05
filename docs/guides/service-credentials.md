---
title: Service credentials
description: Give a long-running service its connection through the system broker, with no key in a file, on Linux, macOS and Windows.
---

# Service credentials

A long-running service needs its credential at start-up, and nobody is at the keyboard to approve it. `keylatch broker service add` enrolls the service once, with your presence. From then on the [system broker](broker.md) releases the connection to that service and to nothing else. It needs the broker, because the broker is what can tell a service from a shell.

Inside the service, the program that asks for the release is `keylatch run <connection> --runtime service -- <command>`. `service` is the runtime that hands a registered service its credential. It is not a sixth mode you choose for an ordinary command; the five modes are in [Modes](../runtime-modes.md).

The broker reads who is asking from the operating system, never from what the process says. In every case a release is audited as `release` with the connection, the service and caller kind `service`, never the value, and a refusal is audited as `security.block`.

| | Linux | macOS | Windows |
|---|---|---|---|
| The service is | A systemd unit | A hidden account `_kl_svc_<name>` and a LaunchDaemon that Keylatch creates | A Windows service running as its own virtual account `NT SERVICE\<name>` |
| The broker checks | The unit's control group, a capability sealed for the unit, and a digest of the unit file, drop-ins and `ExecStart` | The account's user id, the program, a digest of the program and of every script it runs, and the code requirement | The service's SID, its command line and the SHA-256 of its executable |

## Linux: systemd units

1. **Enroll** (you, once). The broker looks the unit up through the service manager and records the unit name, the scope, a SHA-256 over the unit file and its drop-ins, `ExecStart`, and whether a transient unit is allowed. It draws a random 256-bit capability, stores only a keyed hash of it, and hands the capability to the command, which seals it with `systemd-creds encrypt` into `/etc/credstore.encrypted/keylatch-<connection>.cred`.
2. **The unit loads the credential.** `keylatch broker service add` prints the two lines to add: `LoadCredentialEncrypted=keylatch-<connection>:<path>` and `Environment=KEYLATCH_SERVICE_CONNECTION=<connection>`. systemd decrypts the file into `$CREDENTIALS_DIRECTORY` for that unit.
3. **The unit runs its command.** `keylatch run <connection> --runtime service -- <command>` reads the credential file and presents it to the broker. The broker releases the connection only when the peer's control group is the enrolled unit (read from the kernel, not the environment), the capability matches, the unit is not transient (unless enrolled with `--allow-transient`), and the unit file, the drop-ins and `ExecStart` still equal what was enrolled, checked again at every release.

The sealed file holds the capability, not the secret. Anyone who can decrypt it learns a number that is useless outside the unit: from a shell, a transient unit (`systemd-run`), another unit or a unit whose file was edited, the broker refuses it.

```bash
sudo systemctl cat app.service
keylatch broker service add app-db --unit app.service
keylatch broker service add app-db --format ini
```

Put the printed lines in a drop-in (`systemctl edit app.service`), and start the service with an `ExecStart` such as `keylatch run app-db --runtime service -- /usr/local/bin/app`. Enrolling again replaces the connection's earlier enrollment and capability, so name every unit that should keep receiving it.

```bash
keylatch broker service list --json
keylatch broker service remove app-db --unit app.service
```

`keylatch doctor` fails for an enrolled unit whose file, drop-in or `ExecStart` changed, and prints the command to enroll it again once you have reviewed the change. `remove` without `--unit` removes every unit of the connection; delete the credential file when no unit loads it any more.

**System scope (the default, recommended).** The unit is a system service, its file is root's and the credential store `/etc/credstore.encrypted` is root's. Sealing writes there, so the command asks for `sudo` for that one write.

**User scope (`--scope user`).** The unit belongs to your own user manager and the credential goes to `~/.config/credstore.encrypted`. Your unit files are writable by your account, and so by an agent running as you. That is why the unit is pinned by digest, a changed file is refused, and the capability is useless outside the unit. It does not stop a process that can change the unit file and then have you re-enroll it, which needs your presence. Use system scope for anything important. For a user unit the broker must reach your user manager; when it cannot, the release is refused rather than guessed.

A process that can run as the unit's own user inside the unit's control group is the unit. Harden the unit itself (`NoNewPrivileges=`, `ProtectSystem=` and the rest of `systemd-analyze security`). A transient unit is a unit nobody wrote down: enrolling one pins `ExecStart` and nothing else. Prefer a unit file.

## macOS: hidden service accounts

On macOS the service is a hidden account of its own, and the broker releases the connection to the processes that run as that account.

```bash
keylatch broker service add github --unit worker.service -- \
  /usr/local/bin/keylatch run github --runtime service -- /usr/local/libexec/worker --serve
```

Enrolling needs your presence, and `sudo` for the two system changes it makes. It creates:

- the account `_kl_svc_worker`, in the service id range (300 to 399), with no login shell, no home directory and no password, hidden from the login window;
- a root-owned property list, `/Library/LaunchDaemons/dev.keylatch.svc.worker.plist`, that runs the program after `--` as that account. The broker accepts only the property list the command writes, so another key (a second program, a different account, a watched path) makes it refuse.

The service is loaded after the broker has accepted the enrollment, and everything the command created is removed again if the broker refuses. The name is `<name>.service`, 1 to 23 lowercase letters, digits or underscores; one `--unit` is one account and one program. Enrolling a name again replaces its program.

The broker releases the connection only when

- the peer runs as the enrolled account, so your own processes, another service's account and every other account are refused;
- the process is the program the property list starts (which is why `keylatch run` is the program in the example, and the command it runs is a child of it);
- the service is still what was enrolled: the account and its id, the property list, and the SHA-256 of the program and of every script it runs, checked on every release, so any change stops it and `keylatch broker service list` reports it as changed;
- the running code satisfies the code requirement recorded at enrollment, which the Security framework checks against the live process. A re-signed or modified binary fails it.

A program signed with a certificate is pinned to its identifier and team, which survives a rebuild. A program that is only ad-hoc signed, as every Go build is, is pinned to that build's code directory hash, which changes with every rebuild and with `brew upgrade`: after one, the service is refused until it is enrolled again, and the command says so when it pins a hash. A program with no signature is pinned by its SHA-256. A script is pinned by the SHA-256 of the script and of its interpreter; an interpreter found through `/usr/bin/env`, a module run by name and a script named by a relative path cannot be pinned and are refused.

The program, and every directory above it, must belong to root and be writable by root alone (or by the `wheel` group), because anyone who could replace the program or add a file next to it that it loads would be handed the connection. A program in your home directory, or in a Homebrew prefix owned by your account, is refused. Install it with `sudo install` into a directory such as `/usr/local/libexec`.

- The check reads owners and permission bits. An extended access control list (`ls -le`) that lets another account write is not read, so do not grant one on the program or its directories.
- Service accounts use the ids 300 to 399, which macOS leaves to the system and to services. The broker refuses a service account whose id another account also holds. A hundred accounts, the broker's own included, is the most a machine can have.
- A service must be started by `launchd`. A process that another process of the account starts is refused.
- People's accounts are served from id 501 up to 60000.
- Release builds of the broker are built with cgo. A build without it checks the code requirement through the `codesign` tool and logs a warning each time, which is weaker.

`keylatch broker service remove <connection>` unloads the job, deletes the property list and deletes the account once no other connection is enrolled for it. `keylatch broker uninstall --purge` removes every `_kl_svc_*` account, property list and job.

## Windows: per-service SIDs

On Windows the broker releases a connection to a service that runs as its own virtual account, `NT SERVICE\<name>`, and only to the executable the service control manager starts for it. Enroll it as `<name>.service` with `keylatch broker service add`. The broker records the service's SID, its command line and the SHA-256 of its executable, and refuses a release once any of them has changed. Enrolling a name again replaces its record and keeps the connection's other services.

It refuses to enroll a service that runs as another account, one whose executable or directory an account other than SYSTEM, Administrators and TrustedInstaller can write to, or one that another account has already enrolled for the same connection.

Inside the service, `keylatch run <connection> --runtime service -- <command>` asks for the release. There is no credential file to seal.

## Machine credentials

A remote machine, such as a VM or a CI runner, uses a different credential: `keylatch broker machine add` issues a certificate for mutual TLS. See [Machine credentials](machine-credentials.md).
