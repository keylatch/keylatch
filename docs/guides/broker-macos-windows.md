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
| Endpoint | Unix socket `/var/run/dev.keylatch.broker.sock`, made by launchd and handed to the daemon; the `_keylatch` account cannot write `/var/run`, so it cannot replace the socket | Named pipe `\\.\pipe\keylatch-broker` |
| State | `/var/db/keylatch`; the daemon's log is `/var/db/keylatch/broker.log` | `%ProgramData%\keylatch`, readable by the service and SYSTEM only |
| Presence | The system's authorization dialog (password or Touch ID) | Your account password on the secure desktop, or Windows Hello |
| Install rights | root | an elevated prompt |

## Install

The guided `keylatch setup` offers this step at the end ("Install the system broker? It moves keys out of your account [Y/n]", default Yes). On macOS it runs the install through `sudo`; on Windows it asks for administrator rights through a UAC prompt. Where that is not possible it prints the command below and continues. `keylatch setup --broker=yes` installs without asking, `--broker=no` skips the offer.

From the release package or a Homebrew or Scoop install, run once:

```bash
sudo keylatch setup broker        # macOS
```

```powershell
keylatch setup broker             # Windows, elevated prompt
```

On macOS it creates the `_keylatch` account in the service id range, the state directory, a fresh device root in a file only `_keylatch` can read, defines the `dev.keylatch.presence` right in `authorizationdb`, writes three root-owned property lists in `/Library/LaunchDaemons` (`dev.keylatch.broker.plist` for the daemon, `dev.keylatch.authz.plist` for the presence helper and `dev.keylatch.sandbox.plist` for the sandbox helper) and loads them with `launchctl`. launchd makes the broker's socket, `/var/run/dev.keylatch.broker.sock`, and hands it to the daemon. The service runs the programs in `/usr/local/libexec/keylatch`, and the install refuses to continue when `keylatch` in that directory, or a directory above it, is not owned by root and closed to other writers, because the sandbox helper runs that program as root. A Homebrew install is owned by your account, so the install first copies the running `keylatch` and the `keylatchd` beside it into `/usr/local/libexec/keylatch`, and `keylatch` also into `/usr/local/bin` (skipped when that directory is not root's, as with Homebrew on an Intel Mac). Before it writes anything it checks that `/usr/local/libexec/keylatch` (or, when it has to be made, the directory above it) and every directory up to `/` belong to root and cannot be written by a group or by others, and it stops if not; the `/usr/local/bin` copy is skipped on the same test. It does not overwrite programs a package put in `/usr/local/libexec/keylatch` (no copy marker there): it stops and says to run that install's own `/usr/local/bin/keylatch`. The copies belong to `root:wheel` at mode `0755`, set on the open file before it is renamed into place. Each program is read once into memory, hashed, written to a new file in the destination directory, synced, renamed over the target and read back; a copy that does not read back as the bytes that were hashed is removed and the install stops. A source that is not a regular file (or a link to one) is refused. The copy of `keylatchd` is then run with `--version` from the root-owned file, never from where it came from, and the install stops unless it reports the version of the running `keylatch` (a development build is not compared). Nothing is copied when the running `keylatch` is already one of those copies, as after a package install. The install prints one line naming where they went.

What the copy does and does not change: `sudo` already runs the `keylatch` you started as root, and the `keylatchd` beside it sits in the same folder your account can write, so whoever can alter `keylatchd` there can alter `keylatch` and already gets root for the length of the install. Copying adds no capability to that. What it ends is the permanent part: a service that keeps running a program from a folder a user can write to. On Windows it first copies `keylatch.exe` and `keylatchd.exe` from the running program's folder into `Keylatch` under the Program Files folder (found through the shell's known-folder API), owned by the Administrators with a protected DACL: SYSTEM and the Administrators have full control and users may read and run. The same read, hash, write, rename and read-back steps apply. The directory's DACL is set again on every run, the copy note gets its own, and `keylatchd.exe` is run with `--version` from the copy and must report the running version. The services are registered with the copy as their image, so a Scoop install (which is yours to write to) is never what runs as SYSTEM. Each of the three services is read back, and any whose image path is not the Program Files copy (a service from an earlier install, even when nothing needed copying) is pointed at it before the install reports success; one that was running is stopped, and the broker is started again from the copy. Then it creates the state directory with a protected ACL, seals the device root with a CNG key whose ACL names only the service, registers and starts the service, and registers the on-demand `keylatch-prompt` and `keylatch-sandbox` helper services. Neither platform needs a helper in your login session, and neither needs Apple or Microsoft to have signed anything. Running it again keeps everything that exists. The command never replaces a device root, because every key is wrapped by it.

Check the result:

```bash
keylatch broker status --json
keylatch doctor
```

## How presence is checked

Privileged changes (storing a secret, importing policy, adopting, rotating) need proof that a person is at the machine. The broker does not take your word for it.

- **macOS** shows the system's own authorization dialog, in your login session, naming the program that asked and the operation. It needs the password of the account at the console, or Touch ID, every time, and remembers nothing. A program running as you cannot answer it: a root helper of the broker starts the prompt inside your session, on an authorization that exists only in that prompt, so nothing a program of yours holds or has open can be taken for your answer. Over SSH, with no login session to show the dialog, the request is refused.
- **Windows** asks for your account password in a prompt that the system owns. The `keylatch` service starts a small on-demand helper service (`keylatch-prompt`, running as the system account, startable only by the `keylatch` service), which shows the prompt on the secure desktop of your session, like the consent prompt of User Account Control. The prompt names the program that asked and the operation. The typed password goes from the prompt to the helper and from the helper to the `keylatch` service over pipes only the system and that service can open, and the service checks it against your own account. No program running as you ever sees it, and a request that carries a password is not accepted, so a program that asks you for your password itself gets nothing the broker takes. With no interactive session, or no secure desktop, the request is refused after a timeout.
- **Windows Hello** is stronger still, and required once an administrator has enrolled your Hello key: the gesture signs a challenge with a key that never leaves the machine, and the password is then not accepted for your account. The Hello dialog does not show the operation, and any program running as you can ask for a gesture, so approve a Hello prompt only when you started the operation yourself.
- An account with a blank password, or one that may not sign in over the network, cannot be checked with a password on Windows: privileged operations report that presence is unavailable for it.

```powershell
keylatch setup broker --user DOMAIN\alice --key-file key.pem       # elevated prompt, optional
```

Each proof is bound to the digest of one request, is valid for 60 seconds and works once.

## Adopt your existing secrets

```bash
keylatch broker adopt
```

Adopt moves your in-user secrets, policy and audit position into the broker exactly as on Linux, and asks for presence the way the section above describes. Every upstream key that sat in your account is listed afterwards and stays marked **rotate recommended** in `keylatch doctor`.

## Upgrade and remove

Install the new Keylatch package first, then upgrade the broker to match (as an administrator on Windows, in an elevated prompt; with `sudo` on macOS):

```bash
sudo keylatch broker upgrade
```

After `brew upgrade` run it through Homebrew's own binary, so that an older copy in `/usr/local/bin` that comes first on your `PATH` is not the program that runs:

```bash
sudo "$(brew --prefix)/bin/keylatch" broker upgrade
```

After `scoop update keylatch` run `keylatch broker upgrade` from an elevated prompt. Either way the upgrade copies the new programs over the copies in the system location (on Windows a running program is renamed aside and the new one takes its place), then restarts the services. The command rewrites the property lists or service entries from this CLI, keeps the device root and the state, and restarts the broker and the sandbox helper (on Windows it stops the on-demand helper services so that the next request starts them from the new binary). It then runs `--version` of the program the service actually executes (the `ProgramArguments` of the property list, or the image path the service control manager holds) and fails if it is not this CLI's version, which needs no socket. Last it asks the broker for its status, as the account that ran `sudo` on macOS, or directly on Windows; a version-skew reply fails at once. The upgrade never goes through the broker's socket before the restart, so it works on a broker whose version no longer matches the CLI's. A broker that is not installed is not installed by it: run `keylatch setup broker`.

`keylatch broker uninstall` keeps the copies; `keylatch broker uninstall --purge` removes the ones setup made (a `.copied-by-keylatch-setup` note in their directory lists them; only the names it lists are removed, and `/usr/local/bin/keylatch` only if it lists that one) and the scan for leftovers lists them as `program copy`. Programs a package put there are left to the package manager.

`keylatch broker uninstall` stops the broker and removes its service (macOS: unloads the jobs and removes their property lists, sockets and the presence right; Windows: deletes the services) and keeps the device root, the state and the `_keylatch` account. `keylatch broker uninstall --purge` removes everything, after a confirmation on a terminal; it refuses without one. For scripts and CI, `--purge --yes` skips the question. It is refused in an AI session, without root or an administrator, and together with `--export`.

```bash
sudo keylatch broker uninstall --purge --yes
```

| | macOS | Windows |
|---|---|---|
| Services | `dev.keylatch.broker`, `dev.keylatch.authz` (presence helper) and `dev.keylatch.sandbox` jobs, their property lists and sockets | `keylatch`, `keylatch-prompt` (presence helper) and `keylatch-sandbox` services |
| Account | `_keylatch` user and group, and the accounts of enrolled services | the virtual account `NT SERVICE\keylatch`, which goes with its service |
| State | `/var/db/keylatch` (keys, secrets, audit log, device root) | the state directory and the `keylatch-admin` directory (sealed device root, presence enrolments); links inside them are removed, never followed |
| Other | the `dev.keylatch.presence` right, orphaned `dev.keylatch.svc.*` property lists and a device root an earlier build left in the System keychain | the CNG key `KeylatchDeviceRoot` (when its access list allows it) and the AppContainer profiles that contained runs left behind |

On macOS an account is deleted only when it is the one the install made: `_keylatch` must have an id in the service range 300 to 399 and the description the install gives it, and a `_kl_svc_` account must also be named as `UserName` by its `dev.keylatch.svc.*` property list. Anything else is reported as kept and left alone.

On Windows the AppContainer profiles of the account running the purge are deleted with the system call. A profile in another signed-in account's registry is removed through that registry only (that account's profile folder stays). Profiles of accounts that are not signed in cannot be reached: the output names those accounts, and the leftover scan does not cover them. Sign them in and run the purge again, or accept the small leftover. The CNG key `KeylatchDeviceRoot` is deleted by the account running the purge, never by anything stronger. A key made by this version lets Administrators delete it (the delete right only; they cannot use or read it). A key made by an earlier install does not: the purge reports it as kept and prints the manual step (delete the machine key `KeylatchDeviceRoot` from a SYSTEM shell, for example `certutil -csp "Microsoft Software Key Storage Provider" -delkey KeylatchDeviceRoot`). Without the sealed root file it opens nothing. A kept key does not make the purge fail.

It prints each item as removed, missing or kept, ends with a scan, and fails if anything is left; run it again to finish after a failure. The secrets in the broker are gone with it: see [recovering the broker](recovery.md).

## How it protects

| Piece | macOS | Windows |
|---|---|---|
| Peer identity | The daemon reads the connecting process from the socket (`LOCAL_PEERPID`, the audit token with its PID version) and its start time, so a recycled PID is refused. The code identity and parent are recorded. Accounts in the service id range (300 to 399) are served the release of a service credential and nothing else. | The daemon reads the pipe client's process id, the SID of its token and its session. Only user SIDs are served: SYSTEM, service accounts and built-in groups are refused. |
| Endpoint trust | The client refuses a socket owned by any account except you, root or `_keylatch`. | The client refuses a pipe that another account serves; the server must run as `NT SERVICE\keylatch`. |
| Per-user partitions | One partition per user id | One partition per account SID |
| Device root | A file only `_keylatch` can read, mode 0400 (the System keychain in a signed build) | CNG key whose ACL names the service |
| Presence | The system's authorization dialog, evaluated by a root helper | Your account password typed into a system-owned secure-desktop prompt and checked by the service, or a signature from your Windows Hello key |

Policy signing, the key hierarchy, the secret store and the audit log are shared code with the Linux broker. As there, `keylatch audit tail`, `audit verify` and `audit export` go through the daemon and show you only your own events; `audit export --prune` is refused because the daemon prunes its own log.

## Service credentials on macOS

A background service gets its connection from the broker without a person in the loop, and without a file that holds the key. On macOS the service is a hidden account of its own, and the broker releases the connection to the processes that run as that account.

```bash
keylatch broker service add github --unit worker.service -- \
  /usr/local/bin/keylatch run github --runtime service -- /usr/local/libexec/worker --serve
```

Enrolling needs your presence, the way every change to who may receive a credential does, and `sudo` for the two system changes it makes. It creates:

- the account `_kl_svc_worker`, in the service id range (300 to 399), with no login shell, no home directory and no password, hidden from the login window;
- a root-owned property list, `/Library/LaunchDaemons/dev.keylatch.svc.worker.plist`, that runs the program after `--` as that account. The broker accepts only the property list the command writes, so another key (a second program, a different account, a watched path) makes it refuse.

The service is loaded after the broker has accepted the enrollment, so it never runs before it is enrolled, and everything the command created is removed again if the broker refuses. The name is `<name>.service`, 1 to 23 lowercase letters, digits or underscores; one `--unit` is one account and one program. Enrolling a name again replaces its program, and an account that is not one of yours is not touched.

The broker reads who is asking from the kernel, not from anything the process says: the user id of the socket peer and its audit token. It releases the connection only when

- the peer runs as the enrolled account, so your own processes, another service's account and every other account are refused, as is any account in the service range that was not enrolled for the connection;
- the process is the program the property list starts (the process that asks for the release is that program, which is why `keylatch run` is the program in the example, and the command it runs is a child of it);
- the service is still what was enrolled: the account and its id, the property list, and the SHA-256 of the program and of every script it runs, checked on every release, so any change stops it and `keylatch broker service list` reports it as changed;
- the running code satisfies the code requirement recorded at enrollment, which the Security framework checks against the live process (`SecCodeCopyGuestWithAttributes` for the audit token, then `SecCodeCheckValidity`). A re-signed or modified binary fails it.

The requirement is read from the program's signature, so no flag is needed. A program signed with a certificate is pinned to its identifier and team, which survives a rebuild. A program that is only ad-hoc signed, as every Go build is, is pinned to that build's code directory hash (`cdhash`), which changes with every rebuild and with `brew upgrade`: after one, the service is refused until it is enrolled again, and the command says so when it pins a `cdhash`. A program with no signature at all is pinned by its SHA-256. A script is pinned by the SHA-256 of the script and of its interpreter, whether it runs through its `#!` line or after an interpreter named in the property list (an interpreter found through `/usr/bin/env`, a module run by name and a script named by a relative path cannot be pinned and are refused).

The program, and every directory above it, must belong to root and be writable by root alone (or by the `wheel` group). Anyone who could replace the program, or add a file next to it that it loads, would be handed the connection, so a program in your home directory, or in a Homebrew prefix owned by your account, is refused when you enroll it. Install it with `sudo install` into a directory such as `/usr/local/libexec`. The command refuses a program that fails this before it creates anything, and a program argument that holds a control character.

Limits of this check:

- It reads owners and permission bits. An extended access control list (`ls -le`) that lets another account write is not read, so do not grant one on the program or its directories.
- Service accounts are created from the ids 300 to 399, which macOS leaves to the system and to services, and the broker serves exactly that range as services. It assumes nothing else on the machine uses those ids; the broker refuses a service account whose id another account also holds, and creating accounts takes a lock so that two enrollments cannot be given one id. A hundred accounts, the broker's own included, is the most a machine can have.
- A service must be started by `launchd` (its parent process is launchd). A process that another process of the account starts is refused.
- People's accounts are served from id 501 up to 60000. An account with a higher id is not served by the broker at all.
- The uninstall commands for macOS include the command that removes every `_kl_svc_*` account, property list and job.
- Release builds of the broker must be built with cgo. A build without it checks the code requirement through the `codesign` tool and logs a warning each time, which is weaker.

`keylatch broker service remove <connection>` unloads the job, deletes the property list and deletes the account once no other connection is enrolled for it. `keylatch broker service list` shows every service you enrolled and whether it still matches.

## Contained commands

The contained runtime (`keylatch run --runtime contained <connection> -- <command>`) runs a command in a sandbox that hands it placeholders only, never the real value, and gives it no way out except through the daemon's egress proxy. See [the contained runtime](../contained-runtime.md). The mechanism depends on the platform:

| | Linux | macOS | Windows |
|---|---|---|---|
| Isolation | user, mount, PID, IPC, UTS, network and cgroup namespaces, Landlock, seccomp | a Seatbelt profile run by `sandbox-exec` | an AppContainer with no capabilities |
| Files | a private root with the project, the listed paths and an empty home | read access to system directories and the listed paths, write access to the project, a private home and a private temporary directory | the same, granted to the AppContainer for the length of the run |
| Network | none except the forwarder to the egress proxy | none except loopback ports the profile names | none except loopback, which is exempted for the container |
| Limits | cgroup memory, process and CPU limits (not applied to a run the broker starts: the helper's unit caps them as a whole) | not applied | job object limits on memory (per process and for the job) and active processes, and a CPU rate only when the plan sets one (the broker's sets none); the job also ends the run when it closes |

`keylatch doctor --sandbox` reports what the host supports.

Under the broker on macOS the sandbox is started **as you**, not as `_keylatch`. A second LaunchDaemon, `dev.keylatch.sandbox`, starts a root helper on demand behind the socket `/var/run/dev.keylatch.sandbox.sock`, which belongs to root and the `_keylatch` group at mode `0660`, so no other account can open it. The helper reads who you are from your own connection to the broker, which the broker passes along, never from the request; it refuses root, accounts below 500, the broker's own account and accounts it does not know; and it switches to your account before it builds anything. The sandbox then holds placeholders only, and opens only what you could open: the project must be a directory you own, the broker's state is never mounted, and a project in your home works. The forwarder that carries the sandbox's traffic stays in the broker, behind the run's own password, so the sandbox has a loopback port and no path to anything of the broker's. `keylatch doctor` reports the helper's socket as `broker.sandbox_helper`; `keylatch broker upgrade` restarts the helper and `keylatch broker uninstall` removes it with the broker.

## Limits of this release

- Service credentials (`keylatch broker service`): on Windows the broker releases a connection to a service that runs as its own virtual account, `NT SERVICE\<name>`, and only to the executable the service control manager starts for it. Enrol it as `<name>.service` with `keylatch broker service add`; enrolling a name again replaces its record and keeps the connection's other services; the broker records the service's SID, command line and the SHA-256 of its executable, and refuses a release once any of them has changed. It refuses to enrol a service that runs as another account, one whose executable or directory an account other than SYSTEM, Administrators and TrustedInstaller can write to, or one another account has already enrolled for the same connection. Inside the service, `keylatch run <connection> --runtime service -- <command>` asks for the release; there is no credential file to seal. On macOS a service has a hidden account of its own, described above. Remote machine credentials (`keylatch broker machine`) work on both.
- On Windows the broker cannot hand its store to a served command such as `run --action`, because a Windows child cannot inherit the descriptor; it refuses with a message that points to `keylatch run`. macOS serves them as Linux does.
- Socket activation is a systemd feature. The macOS daemon and the Windows service open their own endpoint.
- The placeholder runtime does not put the command in a sandbox on macOS and Windows, as it does on Linux. The command can reach the network directly, but it holds only placeholders, so nothing it sends that way carries the credential. Use the contained runtime when the command must not reach the network on its own.
- On macOS the sandbox helper reads the account database through the C library, so it needs a build with cgo, as the release builds are. A project that is not owned by you, or that holds the broker's state, is refused.
- On Windows the broker serves the contained runtime, and the sandbox runs as you. A third on-demand service, `keylatch-sandbox` (running as the system account, startable only by the `keylatch` service), starts the AppContainer with the token of the command you ran, because the `keylatch` service's own account may not start a process with another account's token and is not made able to. It refuses a command that runs elevated or as an administrator, a service or the system, and a project you do not own. See [the contained runtime](../contained-runtime.md) for what it checks. The run's private directories are under the broker's state and granted to you and the sandbox only.
- Terminal (PTY) runs are not available in the contained runtime on macOS and Windows. Run the command without a terminal.
- On every platform the contained child holds placeholders only; the real value stays in the broker and is substituted on the wire toward the connection's bound hosts.
- The macOS sandbox profile allows only the mach services a command-line tool needs. A tool that needs another system service fails inside the sandbox.
- Windows loopback exemption for an AppContainer is a machine-wide setting that only an elevated account can change; the daemon, or under the broker the `keylatch-sandbox` service, removes the entry when the run ends.
- A Windows Hello key cannot be exported or used by another account. Reinstalling Windows means enrolling a new key.
- A broker installed by an earlier build kept its device root in the System keychain. `keylatch setup broker` moves it into the root file; when the keychain refuses to hand it over, install stops, prints the command that moves it, and never creates a second root.
- On Windows an agent session is the job object that `keylatch run --agent` puts the agent in. A process an agent starts through WMI, Task Scheduler or COM is created by a system service, not by the agent, so it lies outside the job and counts as host, not as an agent; on macOS the lineage is read from the process table instead, so a process whose parents are gone counts as an agent. Human-only actions still need presence, which only the person at the machine can give.
- On macOS the broker reads public process ancestry, checking each step against the process table, so a process whose parents are gone counts as an agent while you have an agent session. A child that an agent detaches by forking twice is moved to `launchd` and cannot be tied back to the agent that started it; it counts as an agent of your first session, and so does one of your own background processes that was started that way. An Endpoint Security extension that follows every fork would attribute a detached child to the session it came from when you run several. It would not free your own detached processes. The extension is built and tested in CI but is not shipped in this release, because it needs an Apple entitlement that has not been granted. Until it ships, classification uses the process table alone. Where it does run, a process that began before the extension started is unknown to it, and the broker falls back to the process table for that process.
- Root on the host and a compromised daemon are outside the model: the daemon is the trusted computing base.
