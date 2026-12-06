---
title: Service credentials for systemd units
description: Give a systemd service its secret through the broker, so the unit gets it and nothing else does.
---

# Service credentials for systemd units

A long-running service needs its secret at start-up, and nobody is at the keyboard to approve it. `keylatch broker service` enrolls the unit once, with your presence, and from then on the [system broker](broker-linux.md) releases the connection to that unit and to nothing else. It needs the broker: the broker is what can tell a unit from a shell.

## How it works

1. **Enroll** (you, once). `keylatch broker service add` asks the broker to look the unit up through the service manager and record: the unit name, the scope, a SHA-256 over the unit file and its drop-ins, `ExecStart`, the SHA-256 of every program on every `ExecStart` line, and of the programs of `ExecStartPre`, `ExecStartPost`, `ExecReload`, `ExecStop`, `ExecStopPost` and `ExecCondition` that are not in a directory chain only root can write (a program of root's such as `/bin/sh` changes with a package and is not pinned, so a routine upgrade does not keep the service from its secret; a command written with a leading `-` whose program is not there is skipped), and whether a transient unit is allowed. The broker reads each program once, as its own `keylatch` account, so it has to be readable by that account (programs under `/usr/bin` are; a mode 0700 program of root is not and cannot be enrolled). The broker draws a random 256-bit capability, stores only a keyed hash of it, and hands the capability to the command, which seals it with `systemd-creds encrypt` into `/etc/credstore.encrypted/keylatch-<connection>.cred`.
2. **The unit loads the credential.** `keylatch broker service add` prints the two lines to add: `LoadCredentialEncrypted=keylatch-<connection>:<path>` and `Environment=KEYLATCH_SERVICE_CONNECTION=<connection>`. systemd decrypts the file into `$CREDENTIALS_DIRECTORY` for that unit.
3. **The unit runs its command.** Inside the unit, `keylatch run <connection> --runtime service -- <command>` reads the credential file and presents its content to the broker. The broker releases the connection only when all of these hold:
   - the peer's control group is the enrolled unit (read from the kernel, not from the environment);
   - the capability matches;
   - the unit is not transient, unless it was enrolled with `--allow-transient`;
   - the unit file, the drop-ins, `ExecStart` (its program and arguments; the start time, pid and status the manager adds to a running unit do not count) and every pinned program still equal what was enrolled, checked again at every release;
   - the pin is of the programs on disk, at their paths, when the unit is checked. It is not tied to the process that connected: a program that is swapped out and put back between enrollment and a release is not detected. Keep the programs a unit runs in directories only root can write.

   The command then starts with the values in its environment, as the connection's runtime contract names them. Output is redacted for the values. Any mismatch is refused and audited as `security.block`; a release is audited as `release` with the connection, the unit and caller kind `service`, never the value.

**The sealed file holds the capability, not the secret.** Anyone who can decrypt it learns a number that is useless outside the unit: from a shell, a transient unit (`systemd-run`), another unit or a unit whose file was edited, the broker refuses it.

## Enroll a unit

```bash
sudo systemctl cat app.service
keylatch broker service add app-db --unit app.service
keylatch broker service add app-db --format ini
```

Put the printed lines in a drop-in (`systemctl edit app.service`), and start the service with an `ExecStart` such as `keylatch run app-db --runtime service -- /usr/local/bin/app`. Enrolling again replaces the connection's earlier enrollment and capability, so name every unit that should keep receiving it. Check the result with:

```bash
keylatch broker service list --json
```

`keylatch doctor` fails for an enrolled unit whose file, drop-in or `ExecStart` changed, and prints the command to enroll it again once you reviewed the change. Remove a unit with `keylatch broker service remove app-db --unit app.service`, or every unit of a connection by leaving `--unit` out; delete the credential file when no unit loads it any more.

## System scope or user scope

**System scope (the default, recommended).** The unit is a system service, its file is root's and the credential store `/etc/credstore.encrypted` is root's. Sealing writes there, so the command asks for sudo for that one write. Services running as system accounts are served for this one request even though the broker serves no other request from those accounts.

**User scope (`--scope user`).** The unit belongs to your own user manager and the credential goes to `~/.config/credstore.encrypted`. This is weaker in one way you should know: your unit files are writable by your account, and so are by an agent running as you. That is why the unit is pinned by digest, a changed file is refused, and the capability is useless outside the unit. It does not stop a process that can change the unit file *and* have you re-enroll it, which needs your presence.

The pin covers the unit file, its drop-ins and the programs it runs. It does not cover the environment the unit starts with, and in user scope a process of your own account can change that without touching any pinned file: `systemctl --user set-environment LD_PRELOAD=...`, or a drop-in or `EnvironmentFile=` under your own configuration directory, makes the pinned program load code of the process's choosing, and that code then holds the credential. The broker cannot read another user's process environment to see it. So **a system-scope unit is pinned and protected against processes of your account; a user-scope unit is only as protected as your own account is.** Use system scope for any secret that must not reach a process running as you, and keep a user-scope unit for a credential you would give to your own account anyway.

For both scopes the broker reads the unit's state from the service manager (`systemctl show`, which uses D-Bus). For a user unit that needs the broker to reach your user manager; when it cannot, the release is refused rather than guessed.

## What is not covered

- The pin is of the programs the unit starts. When `ExecStart` is an interpreter (`/usr/bin/python3 app.py`, `/bin/sh -c ...`) the pin covers the interpreter, not the script. When it is `keylatch run ... -- /usr/local/bin/app` the pin covers `keylatch`, not `app`. Whoever can change the script or `app` can run it with the credential the unit holds, so keep what the unit runs where only root can write it.
- A unit that runs in a file system of its own (`RootDirectory=`, `RootImage=`, `MountImages=` or `PrivateMounts=yes`) cannot be enrolled: the broker cannot see the files the unit runs, so what it would pin is not what runs.
- A package upgrade of a pinned program changes its digest, and the release is refused until you enroll the unit again (`keylatch doctor` says so). Do that after the upgrade, with your presence.

- A process that can run as the unit's own user inside the unit's control group is the unit. Harden the unit itself (`NoNewPrivileges=`, `ProtectSystem=` and the rest of `systemd-analyze security`).
- A transient unit is a unit nobody wrote down: enrolling one (`--allow-transient`) pins `ExecStart` and nothing else. Prefer a unit file.
