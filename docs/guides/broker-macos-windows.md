---
title: The macOS and Windows broker
description: Install the system broker as a LaunchDaemon on macOS or a service on Windows, enroll your presence key, adopt your in-user secrets and see what each platform protects.
---

# The macOS and Windows broker

The broker works the same way on every platform: the keys, the secret store, the policy and the audit log belong to a service account, and a process running as you cannot read them. Only the platform layer differs. This guide covers what is different on macOS and Windows; [the Linux guide](broker-linux.md) explains adopting, rotating and going back, and those commands behave identically here.

Without the broker, Keylatch runs in **in-user mode**, which raises the cost of a leak and is not a boundary against a determined process running as you. `keylatch doctor` says which mode is active and warns while you are in in-user mode.

## What you need

| | macOS | Windows |
|---|---|---|
| Service | LaunchDaemon `dev.keylatch.broker` running as the hidden account `_keylatch` | Service `keylatch` running as `NT SERVICE\keylatch`, a virtual account with no password |
| Endpoint | Unix socket `/var/db/keylatch/run/broker.sock` | Named pipe `\\.\pipe\keylatch-broker` |
| State | `/var/db/keylatch` | `%ProgramData%\keylatch`, readable by the service and SYSTEM only |
| Presence | The system's authorization dialog (password or Touch ID) | Your account password on the secure desktop, or Windows Hello |
| Install rights | root | an elevated prompt |

## Install

From the release package, run once:

```bash
sudo keylatch broker install        # macOS
```

```powershell
keylatch broker install             # Windows, elevated prompt
```

On macOS it creates the `_keylatch` account in the service id range, the state directory, a fresh device root in a file only `_keylatch` can read, defines the `dev.keylatch.presence` right in `authorizationdb`, writes the daemon and presence-helper property lists and loads them with `launchctl`. On Windows it creates the state directory with a protected ACL, seals the device root with a CNG key whose ACL names only the service, registers and starts the service, and registers the on-demand `keylatch-prompt` helper service. Neither platform needs a helper in your login session, and neither needs Apple or Microsoft to have signed anything. Running it again keeps everything that exists. The command never replaces a device root, because every key is wrapped by it.

Check the result:

```bash
keylatch broker status --json
keylatch doctor
```

## How presence is checked

Privileged changes (storing a secret, importing policy, adopting, rotating) need proof that a person is at the machine. The broker does not take your word for it.

- **macOS** shows the system's own authorization dialog, in your login session, naming the program that asked and the operation. It needs the password of the account at the console, or Touch ID, every time, and remembers nothing. A program running as you cannot answer it, and an authorization that was granted before the dialog is refused. Over SSH, with no login session to show the dialog, the request is refused.
- **Windows** asks for your account password in a prompt that the system owns. The `keylatch` service starts a small on-demand helper service (`keylatch-prompt`, running as the system account, startable only by the `keylatch` service), which shows the prompt on the secure desktop of your session, like the consent prompt of User Account Control. The prompt names the program that asked and the operation. The typed password goes from the prompt to the helper and from the helper to the `keylatch` service over pipes only the system and that service can open, and the service checks it against your own account. No program running as you ever sees it, and a request that carries a password is not accepted, so a program that asks you for your password itself gets nothing the broker takes. With no interactive session, or no secure desktop, the request is refused after a timeout.
- **Windows Hello** is stronger still, and required once an administrator has enrolled your Hello key: the gesture signs a challenge with a key that never leaves the machine, and the password is then not accepted for your account. The Hello dialog does not show the operation, and any program running as you can ask for a gesture, so approve a Hello prompt only when you started the operation yourself.
- An account with a blank password, or one that may not sign in over the network, cannot be checked with a password on Windows: privileged operations report that presence is unavailable for it.

```powershell
keylatch broker enroll-presence --user DOMAIN\alice --key-file key.pem       # elevated prompt, optional
```

Each proof is bound to the digest of one request, is valid for 60 seconds and works once.

## Adopt your existing secrets

```bash
keylatch broker adopt
```

Adopt moves your in-user secrets, policy and audit position into the broker exactly as on Linux, and asks for presence the way the section above describes. Every upstream key that sat in your account is listed afterwards and stays marked **rotate recommended** in `keylatch doctor`.

## How it protects

| Piece | macOS | Windows |
|---|---|---|
| Peer identity | The daemon reads the connecting process from the socket (`LOCAL_PEERPID`, the audit token with its PID version) and its start time, so a recycled PID is refused. The code identity and parent are recorded. | The daemon reads the pipe client's process id, the SID of its token and its session. Only user SIDs are served: SYSTEM, service accounts and built-in groups are refused. |
| Endpoint trust | The client refuses a socket owned by any account except you, root or `_keylatch`. | The client refuses a pipe that another account serves; the server must run as `NT SERVICE\keylatch`. |
| Per-user partitions | One partition per user id | One partition per account SID |
| Device root | A file only `_keylatch` can read, mode 0400 (the System keychain in a signed build) | CNG key whose ACL names the service |
| Presence | The system's authorization dialog, evaluated by a root helper | Your account password typed into a system-owned secure-desktop prompt and checked by the service, or a signature from your Windows Hello key |

Policy signing, the key hierarchy, the secret store and the audit log are shared code with the Linux broker.

## Contained commands

Tier D5 (`keylatch run --tier D5 <connection> -- <command>`) runs a command in a sandbox that hands it the real secret value and gives it no way out except through the daemon's egress proxy. See [the contained runtime](../contained-runtime.md). The mechanism depends on the platform:

| | Linux | macOS | Windows |
|---|---|---|---|
| Isolation | user, mount, PID, IPC, UTS, network and cgroup namespaces, Landlock, seccomp | a Seatbelt profile run by `sandbox-exec` | an AppContainer with no capabilities |
| Files | a private root with the project, the listed paths and an empty home | read access to system directories and the listed paths, write access to the project, a private home and a private temporary directory | the same, granted to the AppContainer for the length of the run |
| Network | none except the forwarder to the egress proxy | none except loopback ports the profile names | none except loopback, which is exempted for the container |
| Limits | cgroup memory, process and CPU limits | not applied | job object limits on memory, processes and CPU; the job also ends the run when it closes |

`keylatch doctor --sandbox` reports what the host supports.

## Limits of this release

- Service credentials (`keylatch service`): on Windows the broker releases a connection to a service that runs as its own virtual account, `NT SERVICE\<name>`, and only to the executable the service control manager starts for it. Enrol it as `<name>.service` with `keylatch service enroll`; the broker records the service's SID, command line and the SHA-256 of its executable, and refuses a release once any of them has changed. It refuses to enrol a service that runs as another account, one whose executable or directory an account other than SYSTEM, Administrators and TrustedInstaller can write to, or one another account has already enrolled for the same connection. Inside the service, `keylatch run <connection> --runtime service -- <command>` asks for the release; there is no credential file to seal. The macOS broker refuses every release. Remote machine credentials and `keylatch sync` work on both, except that `sync` cannot rewrite env files through descriptors on Windows.
- On Windows the broker cannot hand its store to a served command such as `call` or `mint`, because a Windows child cannot inherit the descriptor; it refuses with a message that points to `keylatch run`. macOS serves them as Linux does.
- Socket activation is a systemd feature. The macOS daemon and the Windows service open their own endpoint.
- Terminal (PTY) runs are not available in the contained tier on macOS and Windows. Run the command without a terminal.
- A contained run holds the forwarder's loopback port (3128) for its lifetime on macOS and Windows, so only one contained run can be active at a time.
- On Linux the secret reaches the sandbox over an inherited pipe. On macOS and Windows there is no helper process to hand it to, so it is placed directly in the command's environment block by the daemon.
- The macOS sandbox profile allows only the mach services a command-line tool needs. A tool that needs another system service fails inside the sandbox.
- Windows loopback exemption for an AppContainer is a machine-wide setting that only an elevated account can change; the daemon removes the entry when the run ends.
- A Windows Hello key cannot be exported or used by another account. Reinstalling Windows means enrolling a new key.
- A broker installed by an earlier build kept its device root in the System keychain. `keylatch broker install` moves it into the root file; when the keychain refuses to hand it over, install stops, prints the command that moves it, and never creates a second root.
- Root on the host and a compromised daemon are outside the model: the daemon is the trusted computing base.
