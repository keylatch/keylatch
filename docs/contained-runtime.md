# Contained runtime

The contained runtime runs a command inside a Keylatch sandbox that holds a placeholder for the secret, never the
value. The daemon's egress side swaps the real value in, only toward the hosts and in the request
positions the connection binds it to. The daemon, not the caller's client, starts the command. The
client relays the terminal or the standard streams over the control socket; it never sees the value.

```bash
keylatch run --runtime contained stripe -- pnpm test
keylatch doctor --sandbox
```

Use the contained runtime when the command must not reach the network, the host's files or other processes except as the
sandbox allows. A connection with no host bindings cannot be run contained, because there is nothing to
substitute the value into.

## What the sandbox is

On Linux the daemon re-executes the `keylatch` binary as the sandbox's init. The sandbox needs no program
beyond the `keylatch` binary itself.

| Layer | What it does |
|---|---|
| user, mount, PID, IPC, UTS, cgroup and network namespaces | The child is PID 2 of its own PID namespace, root only inside its own user namespace, and sees a private root. Everything it started dies with it. |
| private root | Read-only `/usr`, `/bin`, `/lib*`, a small part of `/etc` (users, groups, the trust store, the linker cache) and the project directory read-write. `/tmp`, `$HOME`, `/run` and `/dev` are private tmpfs. Keylatch state, `~/.ssh`, cloud credentials, browser profiles, agent configuration and the D-Bus socket are not mounted at all. |
| Landlock | A second filesystem layer that mirrors the mounts, plus, on kernels with ABI 4 or newer, a rule that lets TCP connect only to the forwarder's port. |
| seccomp | Refuses `ptrace`, `process_vm_readv/writev`, `keyctl`, `add_key`, `request_key`, `bpf`, `perf_event_open`, `userfaultfd`, `mount` and the new mount API, `pivot_root`, `chroot`, `unshare`, `setns`, `clone` with a namespace flag, `clone3`, module, kexec and reboot calls and `io_uring`. A foreign architecture kills the process. |
| capabilities | The bounding, permitted, effective, inheritable and ambient sets are emptied and `no_new_privs` is set before the command starts. |
| cgroup v2 | One leaf per run for kill-all and, when the host delegates the controllers, memory, process and CPU limits. A run the broker starts has none of this: its sandbox dies with its namespace, and the helper's unit caps tasks and memory for all runs together. |
| network | The namespace has only `lo`. A forwarder on `127.0.0.1:3128` connects each connection to the daemon's egress proxy over a Unix socket. macOS and Windows have no network namespace, so each run's forwarder listens on a free loopback port of its own and runs overlap. |

A connection whose required secret no slot carries on the wire is refused before approval: the child never
holds the value, so a tool that needs it in its own process (request signing or verification, certificate
pinning) cannot run contained, and a field only a protocol adapter serves belongs to the `adapter` runtime.

On macOS and Windows the forwarder is a listener on the host's loopback, so a process that can read the placeholder
can still use the credential toward the bound hosts through it while the run lasts. On macOS any process of the
same user can read the placeholder from the kernel's argument vector; on Windows the child's process is closed to
the user's other processes, and only an administrator with the debug privilege, or the system, can read it. No
such process can obtain the value itself, and the daemon ends the forwarder when the run ends. Under the broker the
Windows sandbox is the user's own process in its own AppContainer, closed the same way.

The command's environment holds the placeholder and a CA bundle in its private home that adds the
run's CA to the system roots; the variables TLS clients read point at it. The real value stays in the
daemon.

## Under the broker

The system broker serves the contained runtime to each user from that user's partition. The egress proxy, the
placeholder session and its CA key run in the broker's account, the real value is read from the partition's store into
the broker's memory, and the sandbox is started **as the user the run is for**, on every platform that has a contained
runtime under the broker. The child holds placeholders only; the kernel applies the user's own permissions to every
path the sandbox mounts, so a project in the user's home works and the sandbox opens nothing the user could not.

- **Linux.** The broker's unit forbids namespaces, so it cannot build a sandbox, and keeps all of its hardening. A
  second socket-activated unit, `keylatch-sandbox.service`, starts the runs. It runs as root with exactly two
  capabilities, `CAP_SETUID` and `CAP_SETGID`, no key, credential or store, and takes requests only from the broker's
  uid, over a socket only the broker's group can open. For each run the broker passes the helper the run's streams, an
  egress connection factory and **the user's own connection to the broker**, as descriptors (`SCM_RIGHTS`). The helper
  reads the user's uid from that descriptor with `SO_PEERCRED` and takes no uid from the request, which is strictly
  parsed, versioned and size-bounded. It refuses uid 0, any uid outside the range the broker serves (1000 to 60000),
  the broker's own account and a user the account database does not know, and it limits the runs per user and in all.
  It then starts a launcher whose groups (from the account database), group and user the kernel sets in that order,
  and the launcher checks that all three user ids, all three group ids and its groups are the account's before it
  does anything else. The launcher resolves the project as the user, refuses a project the user does not own and
  anything that is the broker's state or holds it, and builds the sandbox unprivileged, in a user namespace, as any
  process of the user could. It needs what unprivileged user namespaces need on the host, such as
  `kernel.apparmor_restrict_unprivileged_userns=0` on Ubuntu 24.04; `keylatch doctor --sandbox` reports it for the
  account it runs as. The run lasts as long as the broker's connection: when the broker closes it, the helper kills
  the launcher and the sandbox. Per-run cgroup limits are not applied under the broker: the helper's unit caps tasks and memory for every
  run together, so one user's run can use what the others need until the cap is reached. The helper runs as root without
  the capability to override file permissions, but root's own permissions still open the root-owned files its view of the
  filesystem shows, and `CAP_SETUID` lets it become root again, so its unit makes that view minimal: the filesystem is
  read-only except `/home` (a project anywhere else is read-only to the sandbox, and one in `/tmp` is not visible to a run
  under the broker at all, because the helper's `/tmp` is its own), and the known secrets (`/root`, `/etc/shadow`,
  `/etc/ssl/private`, `/etc/letsencrypt`, keytabs, container and cluster credentials, saved network credentials, `/var/lib`,
  `/var/spool`, `/var/cache`, `/var/www`, the broker's state) are not in it. What remains of a compromised helper is root
  without the capability to override permissions, in that view: it can still write the root-owned files under `/home`, and
  nothing it owns anywhere else. The broker cannot open the
  user's home, so it names the project and the caches by path; the launcher resolves them.
- **macOS.** A second LaunchDaemon, `dev.keylatch.sandbox`, starts the runs. launchd starts its helper on demand behind
  a socket it owns, `/var/run/dev.keylatch.sandbox.sock`, which belongs to root and the `_keylatch` group at mode
  `0660`, so only the broker's group can open it; the helper also serves only a peer whose uid is `_keylatch`'s, read
  with `LOCAL_PEERCRED`. It runs as root, holds no key, credential or store, and reads the account database through the
  C library, so it needs a build with cgo, as the release builds are. For each run the broker passes the helper the
  run's streams and **the user's own connection to the broker** as descriptors (`SCM_RIGHTS`); the helper reads the
  user's uid from that descriptor and takes no uid from the request, which is strictly parsed, versioned and
  size-bounded. It refuses uid 0, any uid outside the range the broker serves (500 to 60000, because macOS gives people
  501 and up), the broker's own account and a user the account database does not know, and it limits the runs per user
  and in all. It then starts a launcher whose groups (from the account database), group and user are set in that order,
  and the launcher checks that its user and group ids and its groups are the account's, and that it cannot return to
  root (macOS cannot read the saved ids, so it tries `setuid(0)` and `setgid(0)` and requires both to fail), before it
  does anything else. The launcher resolves the project as the user, refuses a project the user does not own and
  anything that is the broker's state or holds it, and runs the command under the Seatbelt profile with `sandbox-exec`,
  as the user. The forwarder stays in the broker: the run's loopback listener and its password are the broker's, and it
  dials the broker's own egress socket, so the sandbox holds a port and a password and no path or descriptor to
  anything of the broker's. The run lasts as long as the broker's connection: when the broker closes it, the helper
  tells the launcher to end the sandbox, which finds the run's processes as the in-user daemon does, and kills the
  launcher if it does not exit. Terminal runs and limits are not available, as for the in-user daemon.
- **Windows.** The broker serves it with the user's own account too. The service `NT SERVICE\keylatch` cannot start a
  process with another account's token: that needs `SeAssignPrimaryTokenPrivilege`, which a virtual service account
  does not hold and which Keylatch does not grant it. A third on-demand service, `keylatch-sandbox`, does it. It runs as
  LocalSystem, holds no key, credential or store, and only the `keylatch` service may start, stop or query it or open
  its pipe (a random name made for each start). For each run the broker prepares the run's private directories, opens
  the forwarder, and passes the helper the run's three streams and **the user's own connection to the broker** as
  handles it duplicates from the broker. The user's connection is made at identification level, so the helper does not
  impersonate it: it reads which process is on the other end, checks that the process existed when the connection was
  accepted, so a recycled process id is another process, and takes a primary copy of that process's token. It refuses
  the run unless the token is the user account the broker verified (a local, domain or Entra ID user, never the
  system, a service or a built-in account), is not elevated, holds no enabled Administrators or Service group, is at
  most medium integrity and is not already in an AppContainer; the token is used as given, never its linked token.
  The helper resolves the project as the user: a project the user does not own, a volume root or a program the user
  cannot read is refused, and the AppContainer is granted the project, the read-only caches and nothing else while
  acting as the user, so the user's own permissions decide what may be granted. The AppContainer holds no capability,
  the network filters and port restrictions of the in-user runtime apply, and the run is in a job object that ends it
  when the helper's connection or the job closes and allows no breakaway. The child's process and thread security
  descriptors name the user with only the right to wait for it and query its exit code, so the user's other processes
  cannot read or end it. The request is strictly parsed, versioned and size-bounded, the helper takes no account from
  it and limits the runs per user and in all, and the run lasts as long as the broker's connection. The helper holds
  the loopback exemption of the AppContainer, a machine-wide list it changes under a lock. Terminal runs are not
  available. `keylatch setup broker` registers the service; run it again after an upgrade from a release without it.

The helper takes who a run is for from a descriptor the broker passes, so it checks what the descriptor is. On Linux and
macOS it must be a stream socket that is not listening, bound to the broker's own socket path (an accepted connection of
that listener, whose peer the kernel names), with a real process on the other end. The socket is made where the broker's
account cannot write (`/run/keylatch`, whose directory the socket unit makes and root owns, on Linux; `/var/run`, where
launchd makes it and hands it to the daemon, on macOS), so a compromised broker account cannot remove it and bind
another at its path: the check holds against that account on both. On Linux, a client socket connected to
any other service names that service's owner, and a socket pair or a listener names nothing the helper accepts. On
Windows the handle the helper duplicates from the broker must be the server end of the broker's own pipe. What stays: a
compromised broker can still pass a connection it currently holds from any user it serves, and so start a run as that
user in a project of its choosing, within the limits above (the user's own permissions, the project ownership check and
the placeholders-only environment). It controls the command, the environment and the project, but not the
credentials, caches or home: the launcher derives those from the user's account and refuses a writable path or a home
in the request. The helper trusts the broker as far as the broker's own users, and no further.

Whatever the platform, the broker decides what may be mounted from the caller's point of view and not its own. The
deny list, the `~` of a policy's paths and the toolchain caches are those of the user the run is for, never those of
the broker's account (a user whose home is unknown has no contained runtime). The broker's state directories, its sealed
credential and every directory that holds one are refused as a project or a read-only path, by the broker as written and
again by the launcher once resolved, however they are reached. Paths are compared by what they are on the disk (the device and inode, or the volume and file
index, of each of them and of every directory above them), not by their spelling, against the user's credential directories
and the broker's state, so a link, a bind mount, a case variant on a volume that ignores case, a firmlink, a junction, a
substitute drive and a `\\?\` path all reach the same answer. On Linux the project is checked again once bound, so a path
swapped for a link between the check and the bind is refused. On Windows the project and the caches are opened as the user
and held open from the check until the grants are taken back; the owner is read from the handle and the grant is made
through the handle, never through a name that could reach another directory by then. On macOS the profile names real paths
and Seatbelt matches the real path at each access. The broker's scan of the project after a run is not made
when it cannot open the project; where it can, it opens each file below the project without following a link at any
component and skips anything that is not a regular file (on Windows the file is checked on the open handle, which covers a link or a
non-regular file as the last component, not a link in a directory on the way).

## Other processes of the same user

The sandbox holds placeholders only, so what another process of the same user can read from it is a placeholder. That
is the protection against such a reader, under the broker and with the in-user daemon alike: the sandbox runs as the user,
the user owns its user namespace and so holds `CAP_SYS_PTRACE` over it, and the user's other processes may attach to the
run's processes and read their memory and `/proc/<pid>/environ` at every `kernel.yama.ptrace_scope` (Yama's relation test
does not exclude the owner of a process's user namespace). The sandbox's init clearing its dumpable flag does not change
it: a non-dumpable process refuses ptrace attach and `/proc/<pid>/mem` and `environ` to a same-user process only when
that process lacks `CAP_SYS_PTRACE` in the target's user namespace, and the user holds it over a namespace they own. What the processes hold besides placeholders is readable too: the decoys, the CA bundle, whatever the command itself
has read or computed, and, while the run lasts, the run's egress connection factory, which opens connections only to the
hosts the connection binds. `tests/containment/in_user_same_user_linux_test.go` reads everything a same-user reader can read from a
run's init and command and finds the placeholder and never the value or an encoding of it; where `ptrace_scope` was 0, as
on the host it was run on, the attach was reached on both processes.

Another account has none of that. `TestPlatformsLinuxContainedRunsAsTheCaller` runs in CI against the installed broker
and checks that every process of a run is the user's, that another user gets no ptrace attach and no
`/proc/<pid>/{environ,mem,maps}` of them, that the helper's socket and directory are closed to the user, and that the
broker's state is not in the sandbox. `TestPlatformsMacContainedRunsAsTheCaller` does the same on macOS: every process
of a run is the user's, another user can read neither the run's environment nor its memory, the helper's socket is root's
and the `_keylatch` group's at mode `0660` and refuses the user and another user, the broker's state is not in the
sandbox and not a project, and a project the user does not own is refused. `keylatch doctor` reports `kernel.yama.ptrace_scope` and warns at 0 without the
broker, where an account's processes can attach to one another; the setting does not close an in-user daemon's sandbox.

On Windows `TestPlatformsWindowsContainedRunsAsTheCaller` runs in CI against the installed broker. It reads the token
of the sandbox's process as an elevated administrator and checks that its user is the account that ran the command,
neither the system nor a service account, and that it is in an AppContainer; that another account cannot open the
process; that the user's own other processes can neither read nor end it; and that the broker's state is not in the
sandbox.

## Egress

The egress proxy is the only exit. It allows a destination only when the policy names it: the hosts
the connection's template binds the credential to, plus `egress.allow` from the policy. It resolves
names itself and dials the address it checked, so a rebinding answer cannot move a connection to an
internal address. IP literals, loopback, private, link-local (including the cloud metadata
address), shared and multicast ranges are refused unless the policy names them. Every refusal writes
an `egress.denied` audit event.

`HTTPS_PROXY`, `HTTP_PROXY`, `ALL_PROXY` and `NODE_USE_ENV_PROXY` point at the forwarder. A tool that
ignores them simply cannot connect.

On macOS and Windows the forwarder is a port on the host's loopback, which every account of the machine can
connect to. Each run therefore has a password of its own, carried in the child's proxy settings
(`http://keylatch:<password>@127.0.0.1:<port>`): the forwarder refuses a connection whose first request does not
carry it as `Proxy-Authorization`, with a 407, and removes the header before anything is forwarded. curl, Node,
Python's `urllib`, `git` and Go send it from the URL on their first request; `requests` builds the header from the
same URL. On Linux the forwarder is inside the sandbox's own network namespace and has no password.

## Output and files

Standard output and error pass through an exact-value redactor that also catches the base64,
base64url, hex, URL-encoded and JSON-escaped forms of every value, across chunk boundaries. After the
run, files written under the project are scanned for the same patterns. A hit makes `run` exit 3
and writes a `contained.leak_suspected` audit event with the number of files.

Under the system broker the daemon's service account cannot read a project in a user's home, so the
process that starts the sandbox as the user (the launcher on Linux and macOS, the helper acting as the user
on Windows) makes the scan, and it is given no value. For every way the redactor knows a value can be written
(raw, base64, hex, percent-encoded, JSON-escaped), the broker sends one 32-bit tag of the first 16 bytes
(shorter for a short value), computed with a keyed polynomial hash. The key is drawn once when the broker
starts serving a user and kept until it stops, so runs after the first give a reader no new equations over the
same bytes. The launcher records the project before the run, then tags every 16-byte window of each new or
changed file and of each file name, and returns the bytes that follow each window whose tag is in the list.
The broker holds the report to the plan's bounds, and counts a candidate only where a value would start (at the
start of the returned bytes for a file's content, anywhere in the name for a file's name) and a tag of the plan
fits, then compares the bytes with the real values and the decoys. A match is handled as in an in-user run: the
same audit event and exit status 3. A tag says too little to tell what a window holds, so most reports are
false positives that the broker drops. A changed file too large to read is reported as a finding, as in an
in-user run.

The plan reaches the launcher after the sandbox has started, and the launcher then makes itself unreadable
to its own user (on Linux it clears its dumpable flag, so a process of the same user cannot attach to it or read
its memory, whatever the system's ptrace setting, because the launcher runs in the initial user namespace, where the
user's other processes have no `CAP_SYS_PTRACE` over it, unlike over the sandbox they own; on macOS it refuses
debuggers; on Windows the plan stays in the system service). What a reader that gets past that learns is, per
value, a set of 32-bit tags of the first bytes of each encoding. They are linear in those bytes under a key the
reader also holds, so each encoding is a further constraint on the same bytes: a value of 16 bytes or fewer, or
one a reader can guess in about 2^32 tries, is as good as given, and a long random key is not. A scan that
returns more than 512 candidates or 256 KiB, names more than 64 files too large to read, or does not report at
all is not reported clean: because a child can cause that by writing a great deal, the run exits 3 with
"the files could not all be scanned for the credential" and the audit record of the exit carries
`leak_scan: incomplete`. A project that cannot be read at all is a warning on standard error, with
`leak_scan: unavailable`.

The scan is only as honest as the process that makes it: that process runs as the user, so a process of the
same user that can ptrace it, or that kills it, can suppress or falsify its report. A killed launcher
reports nothing, which counts as an incomplete scan; a falsified one can hide a leak but cannot make the broker
confirm a guess, and what the scan finds is a backstop to the child holding only placeholders, not the control.

A run on Windows executes in session 0, the helper's, where a program that needs a desktop does not start.

A command that holds a value can still encode it in a way no scanner recognizes, for example by
XORing it with a constant before printing it. That is why the contained runtime asks for approval by default.

## Canaries

Every contained run, and every placeholder session, carries decoys: a `KEYLATCH_CANARY_<PROVIDER>` variable and,
in a contained run, honey files in the empty home (`~/.aws/credentials`, `~/.config/gh/hosts.yml`,
`~/.npmrc`) whose keys look real and are worthless. Nothing legitimate sends them anywhere. The
egress proxy and the placeholder proxy look for them, in any common encoding, in the request target, the
head and (for plain HTTP and the placeholder proxy's terminated TLS) the body. The first request that
carries one is refused, the session is suspended or the contained run ended, and a `canary.tripped`
audit event records the host and where it was seen, never the decoy. A tunnel's contents are
opaque, so a decoy inside a pass-through TLS connection is not seen; the target name is.

`keylatch guard scan [path...]` applies the same idea to text: it reports the lines of a file or standard
input that hold a known credential format or a Keylatch canary, without printing them, and exits 2
when it finds any. `--redact` writes the text with the findings replaced instead, so a hook can
filter a prompt or a tool result before it reaches a model.

## Approval

A human caller runs the contained runtime under the connection's policy. An agent or host caller needs an approval
unless the policy pre-approves the exact command (`approval: auto`). The approval is bound to the
argv digest, the runtime, the host set and the lifetime; an approval for one run never applies to
another. Without an approver the daemon refuses the run and says why.

The daemon opens a signed approval request that carries the plan (connection, runtime, caller, project,
argv, hosts, lifetime) and prints the token to the caller before it starts anything. The person runs
`keylatch policy approvals --approve <token>` in their own terminal, which shows the plan and asks for presence bound to
the request hash. The daemon starts the run only when the signed decision names that plan; a
decision is used once and expires with the request.

Changes that widen what a secret can reach need a person at a terminal even when the caller is a
human: creating or widening a custom connection's hosts (`binding.change`, bound to the hosts before
and after), and weakening a local-only delivery mode (`local_only.weaken`). Narrowing needs nothing.
Key-operation allowlists are not yet presence-gated.

## Requirements and limits

- Linux with unprivileged user namespaces, Landlock (Linux 5.13 or newer) and seccomp.
  `keylatch doctor --sandbox` reports each capability and exits 2 when the contained runtime cannot run, 1 when only an
  optional layer (TCP rules, cgroup limits) is missing. The contained runtime never falls back to an uncontained run.
- Ubuntu 24.04 and newer restrict unprivileged user namespaces with AppArmor
  (`kernel.apparmor_restrict_unprivileged_userns`). The daemon's profile or the sysctl must allow
  them.
- The child runs as the daemon's user mapped to root inside its namespace. Files in the project
  that the daemon's user cannot write are read-only to the child. Under the broker the sandbox runs as the user the run is for.
- macOS runs the contained runtime under a Seatbelt profile (`sandbox-exec`) and Windows in an AppContainer inside a job
  object; neither has namespaces or seccomp, and neither supports terminal runs. See
  [the macOS and Windows broker guide](guides/broker-macos-windows.md) for what each confines.
- macOS has no cgroup or subreaper, so the end of a run finds its processes by parentage, process
  group and an environment marker, scanning every 20 ms. A process that is forked, orphaned, leaves
  its group and re-executes with a cleared environment inside one scan is not found; the rest of the
  tree is killed. The profile lets a command read only an allowlist of kernel variables, none of
  which returns another process's arguments or environment.
- The optional `bwrap` backend and a degraded Landlock-only mode are not implemented.
