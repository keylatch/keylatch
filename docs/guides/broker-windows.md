---
title: The broker on Windows
description: Install the system broker as a Windows service, see how presence and classification work, adopt your secrets, upgrade and remove it.
---

# The broker on Windows

On Windows the system broker is the service `keylatch`, running as the virtual account `NT SERVICE\keylatch`, which has no password. The keys, the secret store, the policy and the audit log belong to that account, and a process running as you cannot read them. This guide covers what is specific to Windows; [the system broker](broker.md) explains what the broker adds, and [the Linux guide](broker-linux.md) explains adopting, rotating and going back, which behave the same here. The broker works on x64 and on arm64.

## What you need

| | |
|---|---|
| Service | `keylatch`, running as `NT SERVICE\keylatch`, plus two on-demand helper services, `keylatch-prompt` and `keylatch-sandbox` |
| Endpoint | The named pipe `\\.\pipe\keylatch-broker` |
| State | `%ProgramData%\keylatch`, readable by the service and SYSTEM only |
| Device root | Sealed with a CNG key whose access list names only the service |
| Presence | Windows Hello, or your account password on the secure desktop |
| Install rights | An elevated terminal |

## Install

The guided `keylatch setup` offers this step ("Install the system broker? It moves keys out of your account") and asks for administrator rights through a UAC prompt. Where that is not possible it prints the command and continues. `keylatch setup --broker=yes` installs without asking and `--broker=no` skips the offer. From the release package or a Scoop or winget install, run once in an elevated terminal:

```powershell
keylatch setup broker
keylatch broker status --json
keylatch doctor
```

The install first copies `keylatch.exe` and `keylatchd.exe` from the running program's folder into `Keylatch` under the Program Files folder, owned by the Administrators with a protected access list: SYSTEM and the Administrators have full control and users may read and run. A Scoop install sits where your account can write, so this is what keeps a program you could replace from running as SYSTEM. Each program is read once, hashed, written to a new file, synced, renamed over the target and read back; a copy that does not match is removed and the install stops. The directory's access list is set again on every run, and `keylatchd.exe` is run with `--version` from the copy and must report the running version. When the running `keylatch.exe` is already in that folder, as when an administrator unpacked the release zip there, the programs are written again in place with that owner and access list unless both already have them. The three services are registered with the copy as their image. Each one is read back, and any whose image is not the Program Files copy (a service from an earlier install, even when nothing needed copying) is pointed at it before the install reports success; one that was running is stopped, and the broker is started again from the copy. The broker also refuses to start the prompt or sandbox helper unless the image the service manager holds for it is that copy.

The `keylatch-admin` and state directories are made with the Administrators as owner. An existing one that is a junction, or that anyone but the Administrators or SYSTEM owns, is refused without changing its owner or the permissions of what a link names. The broker checks that directory and each presence key's owner again when it starts and does not use a key it does not trust, so a directory or key a user made beforehand is never trusted.

Then the install creates the state directory with a protected access list, seals the device root with a CNG key whose access list names only the service, registers and starts the service, and registers the on-demand `keylatch-prompt` and `keylatch-sandbox` helper services. It needs nothing in your login session and does not need Microsoft to have signed anything. It never replaces a device root, because every key is wrapped by it, and running it again keeps everything that exists. The sealed root file, and each enrolled Hello key, is then given to the Administrators as owner, because an elevated administrator's new files belong to that administrator's own account and the broker trusts only the Administrators and SYSTEM. The install registers `keylatch`, `keylatch-prompt` and `keylatch-sandbox` as sources of the Application event log. A service that refuses to start stops with service-specific error 20 (its program is not the trusted copy) or 21 (a start-up check failed). It also writes an Application event naming the check and why it failed, so look there first when `sc query keylatch` shows the service stopped.

Unsigned builds do not run on a Windows 11 machine where Smart App Control is enforcing; `keylatch doctor` reports its state.

## How presence is checked

Privileged changes (storing a secret, importing policy, adopting, rotating) need proof that a person is at the machine. The broker does not take your word for it.

The `keylatch` service starts the on-demand helper `keylatch-prompt`, which runs as the system account and which only the `keylatch` service may start. It shows a prompt on the secure desktop of your session, like the consent prompt of User Account Control, naming the program that asked and the operation. The typed password goes from the prompt to the helper and from the helper to the `keylatch` service over pipes that only the system and that service can open, and the service checks it against your own account. No program running as you ever sees it, and a request that carries a password is not accepted, so a program that asks you for your password itself gets nothing the broker takes. With no interactive session, or no secure desktop, the request is refused after a timeout.

Windows Hello is stronger still, and required once an administrator has enrolled your Hello key: the gesture signs a challenge with a key that never leaves the machine, and the password is then not accepted for your account. The Hello dialog does not show the operation, and any program running as you can ask for a gesture, so approve a Hello prompt only when you started the operation yourself. To enroll a key:

```powershell
keylatch setup broker --user DOMAIN\alice --key-file key.pem
```

An account with a blank password, or one that may not sign in over the network, cannot be checked with a password: privileged operations report that presence is unavailable for it. A Hello key cannot be exported or used by another account, so reinstalling Windows means enrolling a new key. Each proof is bound to the digest of one request, is valid for 60 seconds and works once.

## How callers are classified

The broker reads the pipe client's process id, the SID of its token and its session. Only user SIDs are served: SYSTEM, service accounts and built-in groups are refused. The client refuses a pipe that another account serves: the server must run as `NT SERVICE\keylatch`.

`keylatch run --agent` puts the harness in a job object that the broker creates for the session. Your account may only assign a process to it, not query, change or end it. The job allows no breakaway and ends every process when it closes, so a process in the job cannot leave it.

A process that the agent starts through WMI, Task Scheduler or COM is created by a system service, not by the agent. It lies outside the job and counts as `host`, not as an agent. That is a stated limit: human-only actions still need presence, which only the person at the machine can give.

## Adopt your existing secrets

```powershell
keylatch broker adopt
```

Adopt moves your in-user secrets, policy and audit position into the broker exactly as on Linux, and asks for presence as above. Every upstream key that sat in your account is listed afterwards and stays marked **rotate recommended** in `keylatch doctor`.

## Upgrade and remove

Install the new Keylatch package first, then bring the broker to the same version from an elevated terminal:

```powershell
keylatch broker upgrade
```

After `scoop update keylatch`, run it the same way. The upgrade copies the new programs over the copies under Program Files (a running program is renamed aside and the new one takes its place). The command rewrites the service entries from this CLI, keeps the device root and the state, restarts the broker, stops the on-demand helper services so that the next request starts them from the new binary, runs `--version` of the image path the service control manager holds, and fails if it is not this CLI's version. Last it asks the broker for its status.

`keylatch broker uninstall` deletes the services and keeps the device root, the state and the account. `keylatch broker uninstall --purge` removes everything, the event log sources included, after a confirmation on a terminal; `--purge --yes` skips the question and is refused in an agent session, without an administrator, and together with `--export`.

```powershell
keylatch broker uninstall --purge --yes
```

It removes the services `keylatch`, `keylatch-prompt` and `keylatch-sandbox`, the program copies the install made under Program Files (only the names its `.copied-by-keylatch-setup` note lists), the virtual account, the state directory and the `keylatch-admin` directory (sealed device root, presence enrolments; links inside them are removed, never followed), the CNG key `KeylatchDeviceRoot` when its access list allows it, and the AppContainer profiles that contained runs left behind.

- The profiles of the account running the purge are deleted with the system call. A profile in another signed-in account's registry is removed through that registry only. Profiles of accounts that are not signed in cannot be reached: the output names those accounts, and the leftover scan does not cover them. Sign them in and run the purge again, or accept the small leftover.
- Windows does not delete a program that is running. When the purge runs from `keylatch.exe` under Program Files, that copy is renamed aside and deleted, with its folder, at the next restart. The purge reports the copy as removed and says so, and a new install can write its programs there before the restart.
- The CNG key is deleted by the account running the purge, never by anything stronger. A key made with the delete right lets Administrators delete it. A key without that right does not: the purge reports it as kept and prints the manual step (delete the machine key `KeylatchDeviceRoot` from a SYSTEM shell, for example `certutil -csp "Microsoft Software Key Storage Provider" -delkey KeylatchDeviceRoot`). Without the sealed root file it opens nothing, and a kept key does not make the purge fail.

The output lists each item as removed, missing or kept, ends with a scan, and fails if anything is left. The secrets in the broker are gone with it: see [recovering the broker](recovery.md).

## How it protects

| Piece | What it does |
|---|---|
| Peer identity | The pipe client's process id, token SID and session. |
| Endpoint trust | The client refuses a pipe that another account serves. |
| Per-user partitions | One partition per account SID. |
| Device root | A CNG key whose access list names the service. |
| Presence | Your password typed into a system-owned secure-desktop prompt and checked by the service, or a signature from your Windows Hello key. |

Policy signing, the key hierarchy, the secret store and the audit log are shared with the other platforms. `keylatch audit tail`, `audit verify` and `audit export` go through the broker and show you only your own events; see [Audit log](../reference/audit-log.md).

## Service credentials

The broker releases a connection to a service that runs as its own virtual account, identified by its SID, command line and executable hash. See [Service credentials](service-credentials.md#windows-per-service-sids).

## Contained runs under the broker

On Windows the broker serves contained mode, and the sandbox runs as you. A third on-demand service, `keylatch-sandbox`, which runs as the system account and which only the `keylatch` service may start, starts the AppContainer with the token of the command you ran, because the `keylatch` service's own account may not start a process with another account's token. It refuses a command that runs elevated or as an administrator, a service or the system, and a project you do not own. The run's private directories are under the broker's state and granted to you and the sandbox only. The job object caps memory at 4 GiB per process and for the run as a whole, and allows at most 1024 processes at once. Terminal runs are not available. The AppContainer's loopback exemption is machine-wide while a run is active; the `keylatch-sandbox` service removes the entry when the run ends. See [Contained mode](../modes/contained.md).

## Limits

- The broker cannot hand its store to a served command such as `run --action`, because a Windows child cannot inherit the descriptor; it refuses with a message that points to `keylatch run`.
- The `placeholder` mode does not put the command in a sandbox on Windows. The command can reach the network directly, but it holds only placeholders. Use contained mode when the command must not reach the network on its own.
- Root-equivalent access on the host and a compromised broker are outside the model: the broker is the trusted computing base.
