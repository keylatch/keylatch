# Keylatch CLI Reference

## Global flags

| Flag | Description |
|------|-------------|
| `--json` | Output in JSON format |
| `--quiet` | Suppress non-essential output |
| `--log-level` | Set log verbosity (`debug`, `info`, `warn`, `error`) |
| `--version` | Print version information and exit  |

## Exit codes

| Code | Name | Meaning |
|------|------|---------|
| `0` | OK | Command succeeded |
| `1` | UserError | Invalid input or user configuration error |
| `2` | SecurityBlock | Command blocked by LLM-session guard |
| `3` | Missing | Requested resource not found |
| `4` | BackendUnavailable | Credential backend is not reachable |
| `5` | OperationFailed | Internal or unrecoverable error |
| `6` | SecretNotFound | No credential stored for this connection |
| `7` | BootstrapMissing | `keylatch setup` has not been run |
| `8` | InsecureArgv | A sensitive value was passed via argv (shell history leak) |
| `9` | InternalError | Unexpected internal failure |
| `10` | NotImplemented | Reserved; no release command returns it |

---

## Runtime modes

The `--runtime` flag is used with `keylatch run`.

| Mode | LLM sessions | Description |
|------|--------------|-------------|
| `gateway` | Allowed | Default for API-key HTTP services. Credential injected via the local gateway with schema validation; SDK base URL and key variables as well when the template declares SDK routes. |
| `minted` | Serves no connection on its own | Minted credentials (GitHub App, Google Cloud, Azure, OAuth refresh) reach the command as placeholders through keylatchd; the mint policy refuses agents for Google Cloud, Azure and OAuth refresh. |
| `placeholder` | Allowed | Placeholders that keylatchd swaps for the real value toward the connection's own hosts (git, `gh`, npm, pip, cargo, docker). Served by keylatchd. |
| `adapter` | Allowed | A protocol adapter or credential helper authenticates for the child (databases, git credential, ssh-agent). Served by keylatchd. |
| `contained` | Policy and approval | A Keylatch sandbox that holds placeholders; the real value appears only on the wire to the bound hosts. Only with `--runtime contained`; never selected automatically. |

The `gateway`, `placeholder` and `adapter` modes are permitted in LLM sessions. Raw credential values are never returned to the agent process in any mode. No command prints a stored credential value.

---


## Commands

This section is generated from the command tree (`go test ./internal/cli -run TestCLIReferenceHasNoDrift` with `KEYLATCH_UPDATE_REFERENCE=1` rewrites it). Ten commands and `help` are visible; `guard`, `git-credential`, `docker-credential`, `health` and `mcp` are plumbing that harness configurations, git, Docker and container health checks call, and are not listed.

{/* cli-reference:begin */}
### `keylatch audit`

Read, verify and export the audit log.

```
keylatch audit
```

```text
The audit log records every decision Keylatch makes, without a value, in a
hash-chained append-only file. Pruning old entries is automatic.
```

Examples:

```
keylatch audit tail -n 50
keylatch audit verify
keylatch audit export --format json --output audit.json
```

#### `keylatch audit export`

Export the audit log, and optionally prune what is past retention.

```
keylatch audit export [flags]
```

```text
Write the audit events in a time range as JSON Lines. Every line holds the
event (names and counters, never values) with its file, sequence number and chain
hash. The chain of each log file that can hold events in the range is verified
first and nothing is written when it fails. Blocked in LLM sessions.

--prune removes the entries older than the retention period (audit.retain_days,
365 days by default) after the export. The daemon also prunes on its own. A pruned
log still verifies: see 'keylatch audit verify'.
```

| Flag | Default | Description |
|------|---------|-------------|
| `--format` | `jsonl` | output format (jsonl) |
| `--output` |  | write to this file (mode 0600) instead of stdout |
| `--prune` |  | remove entries older than the retention period after exporting |
| `--since` |  | first event time to export (RFC3339) |
| `--until` |  | last event time to export (RFC3339) |

Examples:

```
keylatch audit export --format json --output audit.json
keylatch audit export --format json --output audit.json --prune
```

#### `keylatch audit tail`

Show the latest audit events, or the events since a time.

```
keylatch audit tail [flags]
```

```text
Show the last events of the audit log (-n sets how many) and, with --follow,
keep printing new ones. With --since, show the events of the past duration
(1h, 24h, 7d, 30d) instead, optionally narrowed by --agent, --outcome
(ok, denied, error, warn) and --provider. A filter without --since looks at the
past 24 hours.
```

| Flag | Default | Description |
|------|---------|-------------|
| `--agent` |  | filter by agent/actor name |
| `-f`, `--follow` |  | live-follow new events (Ctrl-C to stop) |
| `--json` |  | output in JSON Lines format (machine-readable) |
| `-n`, `--lines` | `20` | number of lines to show (without -f) |
| `--outcome` |  | filter by outcome: ok, denied, error, warn |
| `--provider` |  | filter by provider/backend name |
| `--since` |  | show the events of the past duration, for example 24h or 7d |

Examples:

```
keylatch audit tail -n 20
keylatch audit tail --follow
keylatch audit tail --since 7d --outcome denied
```

#### `keylatch audit verify`

Verify the audit chain, and optionally that an anchor appears in it.

```
keylatch audit verify [flags]
```

```text
Verify the HMAC chain of the audit log. With --anchor <file>, also check that the
sequence number and hash recorded by 'keylatch audit tail --json' appear in the
log: a log truncated after the anchor was taken fails.

A log shortened by 'audit export --prune' starts after a prune checkpoint kept
beside it (audit.log.pruned); verify reports the sequence number the prune
reached. A log that starts after seq 1 without a matching checkpoint fails.
```

| Flag | Default | Description |
|------|---------|-------------|
| `--anchor` |  | file holding the output of 'audit tail --json' to check against the log |
| `--json` |  | output the result as JSON |

Examples:

```
keylatch audit verify
keylatch audit verify --json
```

### `keylatch broker`

Inspect and maintain the system broker.

```
keylatch broker
```

```text
The system broker keeps keys, secrets, policy and the audit log under its own
OS user. Install it with 'keylatch setup broker'. Upgrade it together with the
CLI: a CLI that talks to an older broker sends requests the broker may not know.
```

Examples:

```
keylatch broker status
sudo keylatch broker upgrade
keylatch broker machine list
```

#### `keylatch broker adopt`

Move your in-user secrets and policy into the broker.

```
keylatch broker adopt
```

```text
Move the secrets, the policy and the audit position of your in-user install into
the broker. Every secret is checked with a keyed hash after the move; only then
are your gateway tokens revoked and your in-user key material (the vault
identity, keyring, signing key and audit salt) shredded.

The move needs your presence (polkit, your own password). Every upstream key
that sat in your account is listed afterwards with 'rotate recommended': a
process of your account could have read it.
```

Examples:

```
keylatch broker adopt
```

#### `keylatch broker machine`

Issue credentials that let a remote machine call a domain's connections.

```
keylatch broker machine
```

```text
Issue, revoke and list machine credentials. A credential is an Ed25519 key pair
and a certificate signed by the system broker's machine CA; the certificate
names one domain (namespace), the capabilities the machine holds and its expiry.
The private key is made on this host and never sent to the broker.

The machine presents the file with 'keylatch run --remote --action <addr> --machine-key
<file> <connection> <action>'. The broker serves it over mutual TLS 1.3 on the
address set with 'keylatch config set gateway.machine_listen <host:port>', checks
revocation on every request and uses only the certificate's domain.
```

Examples:

```
keylatch broker machine list
```

##### `keylatch broker machine add`

Issue a machine credential.

```
keylatch broker machine add --domain <namespace> --name <name> --caps <c1,c2> --ttl <duration> --out <file> [flags]
```

```text
Issue a credential that lets one remote machine call the connections of a
domain (namespace) with the capabilities you name, until it expires. The private
key is made on this host and never sent to the broker. Needs your presence.
```

| Flag | Default | Description |
|------|---------|-------------|
| `--caps` | `[call]` | capabilities the machine holds |
| `--domain` |  | namespace the machine may use (required) |
| `--name` |  | machine name: lower-case letters, digits and dashes (required) |
| `--out` |  | file to write the key and certificate to (required) |
| `--ttl` | `24h0m0s` | how long the credential is valid |

Examples:

```
keylatch broker machine add --domain default --name ci --caps call --ttl 24h --out ci.key
```

##### `keylatch broker machine list`

List issued machine credentials.

```
keylatch broker machine list [flags]
```

```text
List the machine credentials the broker has issued: name, domain, capabilities,
serial, expiry and whether each was revoked.
```

| Flag | Default | Description |
|------|---------|-------------|
| `--json` |  | print JSON |

Examples:

```
keylatch broker machine list --json
```

##### `keylatch broker machine remove`

Revoke a machine credential (needs your presence).

```
keylatch broker machine remove <name>
```

```text
Revoke a machine credential. The broker checks revocation on every request, so
the machine loses access at once. Needs your presence.
```

Examples:

```
keylatch broker machine remove ci
```

#### `keylatch broker service`

Let systemd units receive a connection.

```
keylatch broker service
```

```text
Enrol the service units that may receive a connection's credential from the
broker, list them and remove them.
```

Examples:

```
keylatch broker service list
```

##### `keylatch broker service add`

Let units receive a connection and print the unit lines that load it.

```
keylatch broker service add <connection> --unit <unit>... [-- <program> [args...]] [flags]
```

```text
Enroll the named units for a connection. The broker reads each unit's state from
the service manager, shows you what it is about to allow and asks for your
presence. Enrolling again replaces the connection's previous enrollment and
capability, so list every unit that should keep receiving it.

--scope system (the default, recommended) seals the capability into
/etc/credstore.encrypted and needs root for that one write (sudo is asked).
--scope user seals it into ~/.config/credstore.encrypted; the unit files of a
user manager are writable by that user, so they are pinned by digest and the
capability is useless outside the unit.

On macOS a service is <name>.service, and enrolling it also creates it: a hidden
account _kl_svc_<name> and a root-owned LaunchDaemon that runs the program
after "--" as that account (sudo is asked for the account and the property
list). Only a process running as that account is released the connection, and
only while that program is the one enrolled: pinned by its SHA-256 and, for a
signed program, by its code requirement (an ad-hoc signed program, such as a
Go build, is pinned to that build and has to be enrolled again after a
rebuild); a script is pinned by its own digest and its interpreter's. The
program and every directory above it must be owned and writable by root alone.
The program is the process that asks the broker, normally keylatch itself:

  keylatch broker service add github --unit worker.service -- \
    /usr/local/bin/keylatch run github --runtime service -- /usr/local/libexec/worker --serve

After enrolling, the unit lines that load the credential are printed; --format
picks their form.
```

| Flag | Default | Description |
|------|---------|-------------|
| `--allow-transient` |  | also accept units created with systemd-run, which have no unit file |
| `--format` | `ini` | output format: json or ini |
| `--scope` | `system` | service manager the units belong to: system or user |
| `--unit` |  | service unit that may receive the connection (repeatable) |

Examples:

```
keylatch broker service add github --unit deploy.service
keylatch broker service add github --unit deploy.service --scope user
```

##### `keylatch broker service list`

List enrolled units and whether they still match their enrollment.

```
keylatch broker service list [flags]
```

```text
List the service units enrolled for a connection and whether each still matches
what was enrolled.
```

| Flag | Default | Description |
|------|---------|-------------|
| `--json` |  | print JSON |

Examples:

```
keylatch broker service list --json
```

##### `keylatch broker service remove`

Stop units receiving a connection.

```
keylatch broker service remove <connection> [flags]
```

```text
Stop the units of a connection receiving its credential. With --unit, remove one
unit; without, every unit of the connection. Needs your presence.
```

| Flag | Default | Description |
|------|---------|-------------|
| `--unit` |  | revoke this unit only (default: every unit of the connection) |

Examples:

```
keylatch broker service remove github
keylatch broker service remove github --unit deploy.service
```

#### `keylatch broker status`

Show active scoped tokens (no credential values).

```
keylatch broker status
```

```text
Show whether the system broker serves you (mode: broker) or keys stay in
your own account (mode: in-user), and the daemon's state.

When this process holds the broker's token cache it also lists the active
scoped tokens (Provider | Actor-HMAC | Scoped-Token-ID | Expires-At |
Inserted-At). The cache normally lives in the gateway: 'keylatch gateway
status' shows it. No credential values (sk-..., JWT, etc.) are ever printed.
```

Examples:

```
keylatch broker status
keylatch broker status --json
```

#### `keylatch broker uninstall`

Stop and remove the system broker.

```
keylatch broker uninstall [flags]
```

```text
Stop the broker and remove its service. The broker's own state (its keys,
secrets and audit log), its device root and its system account stay, so a later
'keylatch setup broker' brings the same broker back. On Linux the services are
stopped and disabled and the unit files stay; on macOS the jobs are unloaded and
their property lists, sockets and the presence right are removed; on Windows the
services are deleted. With --export, first copy every secret the broker holds
for you back into an in-user install (needs your presence), so Keylatch keeps
working without it.

With --purge, remove the broker completely instead, with everything it made:
  Linux    the keylatchd and keylatch-sandbox sockets and services, the polkit
           policy, the keylatch account and group, /var/lib/keylatch (keys,
           secrets, audit log), /etc/keylatch (the sealed device root) and the
           socket directories /run/keylatch and /run/keylatch-sandbox
  macOS    the broker, presence helper and sandbox helper LaunchDaemons with
           their property lists and sockets, the dev.keylatch.presence right,
           the _keylatch account and group, the accounts of enrolled services
           and /var/db/keylatch (keys, secrets, audit log, device root)
  Windows  the keylatch, keylatch-prompt and keylatch-sandbox services, the
           virtual account NT SERVICE\keylatch, the state directories (keys,
           secrets, audit log, sealed device root) and the AppContainer
           profiles of contained runs
It asks for confirmation on a terminal and refuses without one; --yes answers
for you, for scripts, and is refused in an AI session. It needs root (an
administrator on Windows), reports each item it removed or found already gone,
and can be run again after a failure to finish the job. It ends with a scan and
fails if anything of the broker is left. The secrets it holds are gone with it:
run --export first, or keep a 'keylatch config backup'.
```

| Flag | Default | Description |
|------|---------|-------------|
| `--export` |  | first copy the broker's secrets back into an in-user install |
| `--purge` |  | remove the broker completely: its account, state, helpers and socket directories (cannot be undone) |
| `--yes` |  | with --purge, do not ask for confirmation (refused in an AI session) |

Examples:

```
keylatch broker uninstall --export
sudo keylatch broker uninstall
sudo keylatch broker uninstall --purge
sudo keylatch broker uninstall --purge --yes
```

#### `keylatch broker upgrade`

Bring the installed broker to this CLI's version.

```
keylatch broker upgrade
```

```text
Rewrite the broker's service files from this CLI, keep its device root and
state, restart the broker and the sandbox helper so they run the installed
binaries, and check that the broker answers with this CLI's version. The
programs themselves (keylatchd and keylatch) come from your package or archive:
install the new ones first. On macOS and Windows the upgrade copies the running
keylatch and the keylatchd beside it over the copies setup made in the system
location, so run it from the new install (after brew upgrade, through
"$(brew --prefix)/bin/keylatch"). Linux units enrolled for service credentials
pin the programs they run: after a package upgrade changes one, enroll the unit
again. Run it together with every CLI upgrade: a new CLI
that talks to an older broker sends requests the broker does not know.

The upgrade never goes through the broker's socket, so it works on a broker whose
version this CLI does not match, or that does not answer. The broker applies its
own state migrations when it starts. A broker that is not installed is not
installed by this command: run 'keylatch setup broker'. Needs root or an
administrator.
```

Examples:

```
sudo keylatch broker upgrade
```

### `keylatch config`

Read and change settings, back up and restore, rotate keys.

```
keylatch config
```

```text
Manage the Keylatch configuration file (~/.keylatch/config.json), which holds
no secret, back up and restore Keylatch's own configuration, and rotate the keys
that protect the vault. Credentials are added with 'keylatch connection add'.
```

Examples:

```
keylatch config get
keylatch config set backend keychain
keylatch config backup --output keylatch-backup.tar
```

#### `keylatch config backup`

Back up keylatch's configuration (never secret values).

```
keylatch config backup [flags]
```

```text
backup writes keylatch's own configuration to a tar archive: settings,
policy and grants, custom secret registrations, actors, provider templates and
gateway settings. It holds no secret value: those stay in your vault, and you
recover them from the vault's own export or history.

With the system broker installed the policy in the backup is the broker's signed
policy, read from the broker.

A backup never holds keylatch's key material (keyring, vault identity, gateway
signing key, audit key and salt, proxy CA key), vault access credentials from
'keylatch setup vault', sealed Bitwarden sessions, the audit log or anything
the vault returns. Credential references in config.json are removed.

The archive carries a SHA-256 manifest and is written with mode 0600. It has no
passphrase: it maps your setup (vault references, hostnames, policy), so keep
it private or encrypt it with your own tools. The writer refuses if a secret
scan finds a credential format or a canary in the content.

Put it back with 'keylatch config restore'. See docs/backup.md.
```

| Flag | Default | Description |
|------|---------|-------------|
| `--json` |  | print the file list and counts as JSON |
| `--output` |  | output file path (default: keylatch-config-&lt;timestamp&gt;.tar in cwd); never overwritten |

Examples:

```
keylatch config backup --output keylatch-backup.tar
keylatch config backup --json
```

#### `keylatch config get`

Print one setting, or all of them when no key is given.

```
keylatch config get [<key>] [flags]
```

```text
Print the value of one configuration key, or every setting when no key is
given. Only non-secret values are stored in the configuration.
```

| Flag | Default | Description |
|------|---------|-------------|
| `--json` |  | output as JSON |

Examples:

```
keylatch config get backend
keylatch config get --json
```

#### `keylatch config keys`

Rotate the keys that protect the vault.

```
keylatch config keys
```

```text
Rotate the keys that protect the vault. The status of the keys shows in 'keylatch doctor'.
```

Examples:

```
keylatch config keys rotate
keylatch config keys rotate --to passphrase
```

##### `keylatch config keys rotate`

Rotate the vault key, the keyring term or the broker master key.

```
keylatch config keys rotate [flags]
```

```text
Rotate the keys. With the system broker installed this replaces the broker
master key and rewraps every key it holds. Otherwise it starts a new data key
term in the keyring and brings the keyring to the current root-of-trust schema.
With --to keystore or --to passphrase it moves the vault key under the OS
keyring or a passphrase typed on the terminal instead, generating a fresh key;
with --to xchacha20-poly1305 or --to aes-256-gcm it re-encrypts every stored value under that cipher.
Needs a human at a terminal.
```

| Flag | Default | Description |
|------|---------|-------------|
| `--to` |  | move the vault key to keystore or passphrase, or re-encrypt under xchacha20-poly1305 or aes-256-gcm |

Examples:

```
keylatch config keys rotate
keylatch config keys rotate --to keystore
```

#### `keylatch config restore`

Restore keylatch's configuration from a backup.

```
keylatch config restore <archive> [flags]
```

```text
restore puts back a configuration backup written by 'keylatch config backup'. It
replaces settings, policy, grants, custom secret registrations, actors, provider
templates and gateway settings, so a human approves it at a terminal.

Every file is checked before anything is written: the format version, the
allowlist, the SHA-256 manifest, path traversal and the content of each file.
On any error nothing is written. --dry-run shows the changes against the
current configuration and writes nothing.

Policy documents are replaced as a set. With the system broker installed the
policy lives in the broker: the rules and documents of the backup are sent to it
and the broker signs them after you approve (your system password or Touch ID),
the rest is restored as usual. config.json keeps this machine's own credential
references. Secret
values are not part of a backup: run 'keylatch setup vault' and
'keylatch gateway up' again on a new machine.

An old backup of secret values (from earlier versions of 'keylatch config backup') is
refused. Recover secret values from your vault; see docs/backup.md.
```

| Flag | Default | Description |
|------|---------|-------------|
| `--dry-run` |  | show the changes against the current configuration and write nothing |
| `--json` |  | print the changes as JSON |

Examples:

```
keylatch config restore keylatch-backup.tar --dry-run
keylatch config restore keylatch-backup.tar
```

#### `keylatch config set`

Set a configuration value.

```
keylatch config set <key> <value> [flags]
```

```text
Set a non-secret configuration value. Keys that look like credentials
(password, secret, token, key, etc.) are rejected — use 'keylatch connection add' instead.
```

| Flag | Default | Description |
|------|---------|-------------|
| `--allow-wildcard` |  | with gateway.machine_listen: accept an address that names every interface |

Examples:

```
keylatch config set backend keychain
keylatch config set gateway.machine_listen 127.0.0.1:7443
```

### `keylatch connection`

Add, inspect, test and remove connections.

```
keylatch connection
```

```text
A connection is a stored credential for a provider or a custom service, with
the rules that decide where it may be sent. Commands here never print a value.
```

Examples:

```
keylatch connection list
keylatch connection add openai
keylatch connection show openai
```

#### `keylatch connection add`

Connect a provider, a catalog app or a custom service.

```
keylatch connection add [provider] [flags]
```

```text
Connect a provider template or an app from the catalog by id.

Without an id on a terminal, an interactive search over the catalog picks one.
With --custom the connection is a custom secret for a service that has no
template: a value (typed at the hidden prompt with --value-stdin, or an op://,
aws-sm:// or hashivault:// reference with --ref), the hosts and paths it may be sent to,
and how it is injected. Without a name, --custom asks for them interactively.
An agent session cannot add a custom secret.

On an existing connection, --local-only FIELD=MODE changes how that field is
delivered; weakening the delivery needs a human.
```

| Flag | Default | Description |
|------|---------|-------------|
| `--accept-unverified` |  | catalog apps: connect an unverified entry without the terminal confirmation (approval is still required) |
| `--account` |  | account name (multi-account providers) |
| `--base-url-env` |  | env var that receives the gateway URL in `keylatch run` |
| `--basic` |  | inject as HTTP basic auth with this user name |
| `--class` |  | connection class: dev, test or prod |
| `--custom` |  | add a custom secret for a service with no provider template |
| `--env` |  | custom: environment variable the child reads, NAME or field=NAME (repeatable) |
| `--expect` | `200` | custom: status --test-url must return |
| `--expires-at` |  | RFC3339 time the credential expires (shown by connection list) |
| `-f`, `--field` |  | supply a field value: -f name=value (repeatable; use @- for stdin) |
| `--from-env` |  | read secret fields from environment variables (uses SecretField.EnvVar) |
| `--header` |  | inject as a header, e.g. "Authorization: Bearer &#123;value&#125;" |
| `--host` |  | custom: host[:port] the secret may be sent to (repeatable) |
| `--json` |  | output as JSON |
| `--local-only` |  | deliver a field without a stored value: --local-only FIELD=ephemeral\|operation\|contained (repeatable) |
| `--method` |  | allowed HTTP method (repeatable; default GET, HEAD, POST, PUT, PATCH, DELETE, OPTIONS; TRACE and CONNECT are never allowed) |
| `--mode` |  | runtime mode override |
| `--namespace` | `default` | vault namespace |
| `--no-test` |  | store credential without running a connection test (useful for CI/smoke tests) |
| `--non-interactive` |  | skip interactive prompts; fail if required fields are missing |
| `--path` |  | allowed upstream path prefix (repeatable; default /) |
| `--placeholder-min-length` | `32` | custom: placeholder minimum length |
| `--placeholder-prefix` |  | custom: placeholder prefix the client library expects |
| `--provider` |  | provider kind; "custom" declares the connection's own bindings |
| `--provider-ref` |  | resolve a field from an external store URI: --provider-ref field=op://vault/item/field   Supported: op://vault/item/field  aws-sm://region/secret[#key]  hashivault://mount/path[#field]  bw://&lt;org-or-personal&gt;/&lt;collection&gt;/&lt;item&gt;/&lt;field&gt; |
| `--query` |  | inject as this query parameter |
| `--ref` |  | catalog apps: take the key from an external store reference (op://..., aws-sm://..., hashivault://...) instead of prompting |
| `--replace` |  | change an existing secret: new rules (all rule flags again) and, with --value-stdin or --ref, a new value |
| `--slot` |  | custom: request slot, e.g. header:Authorization:Bearer, query:name, basic:user (repeatable) |
| `--stdin-field` |  | read this named field from stdin |
| `--test-url` |  | custom: https URL inside the hosts to request through the placeholder proxy once the binding is saved |
| `--value-stdin` |  | read the secret value from stdin |

Examples:

```
keylatch connection add openai
printf '%s' "$KEY" | keylatch connection add openai -f api_key=@-
keylatch connection add acme --custom --value-stdin --host api.acme.example --header "Authorization: Bearer {value}"
keylatch connection add acme --custom --ref op://Private/acme/key --host api.acme.example --header "Authorization: Bearer {value}"
```

#### `keylatch connection list`

List connections with their status and expiry.

```
keylatch connection list [flags]
```

```text
List the connections Keylatch holds, including custom secrets: provider, account,
status, when each was last tested, when its credential expires and whether it
is usable in this session. Only metadata is shown, never a value.
```

| Flag | Default | Description |
|------|---------|-------------|
| `--json` |  | output as JSON |

Examples:

```
keylatch connection list
keylatch connection list --json
```

#### `keylatch connection remove`

Remove a connection and its stored values.

```
keylatch connection remove <connection> [flags]
```

```text
Remove a connection: its secret fields, config fields and metadata. A custom
secret is removed with its stored value. The removal cannot be undone.
```

| Flag | Default | Description |
|------|---------|-------------|
| `--account` | `default` | account name (multi-account providers) |
| `--force` |  | skip the confirmation prompt |
| `--namespace` | `default` | vault namespace |

Examples:

```
keylatch connection remove openai
keylatch connection remove acme --force
```

#### `keylatch connection rollback`

Restore a connection's previous credential.

```
keylatch connection rollback <connection> [flags]
```

```text
Create a new version of each stored field of the connection with the value of
the version before the current one. Version numbers only increase: rolling back
adds a version rather than moving a pointer. Needs a human terminal.
```

| Flag | Default | Description |
|------|---------|-------------|
| `--force` |  | skip the confirmation prompt |
| `--namespace` | `default` | vault namespace |

Examples:

```
keylatch connection rollback openai
keylatch connection rollback openai --force
```

#### `keylatch connection show`

Show a connection's rules and template, never a value.

```
keylatch connection show <connection>
```

```text
Show what a connection holds and how it may be used: the fields (masked), the
provider template, the runtime modes and the actions it offers. A custom secret
shows its hosts, paths and injection rule. No value is ever printed.
```

Examples:

```
keylatch connection show openai
keylatch connection show acme --json
```

#### `keylatch connection test`

Test a connection, or every connection when none is named.

```
keylatch connection test [connection] [flags]
```

```text
Test that a connection's credential works against its provider. With no name,
every connection is checked against its provider schema.
```

| Flag | Default | Description |
|------|---------|-------------|
| `--namespace` | `default` | vault namespace |
| `--strict` |  | treat unknown config keys as errors |

Examples:

```
keylatch connection test openai
keylatch connection test --strict
```

### `keylatch doctor`

Diagnose keylatch configuration and environment.

```
keylatch doctor [flags]
```

```text
Doctor runs a series of diagnostic checks and reports on the health of
your keylatch installation.

Exit codes:
  0 — all checks passed (warnings are informational only)
  1 — warnings present but no blocking failures
  2 — at least one check failed (blocking failure)
```

| Flag | Default | Description |
|------|---------|-------------|
| `--agent-socket-probe` |  | probe daemon socket reachability from this process; invoke through the harness shell tool |
| `--agents` |  | report, for every supported agent harness, whether it is installed here and whether its Keylatch hook, MCP server and rules are in place |
| `--category` |  | comma-separated list of categories to run (e.g. environment,backends) |
| `--env` |  | list the environment variables Keylatch reads and the agent session signals it recognises |
| `--fix` |  | attempt automated repair for checks with a safe, idempotent fix (currently: moving and re-owning macOS keychain items); prints 'no automated repair' for everything else |
| `--json` |  | output as JSON (v1 schema: _schema, exit, checks, summary) |
| `--paths` |  | show the well-known Keylatch paths |
| `--quiet` |  | suppress table output; only exits with the appropriate code |
| `--redact-paths` |  | hash path values in output (for support bundles) |
| `--sandbox` |  | report what this host lets the contained runtime do: namespaces, Landlock, seccomp and cgroups |
| `--verbose` |  | show all checks, including passing ones |
| `--yes` |  | skip the interactive confirmation prompt for --fix (required when combined with --quiet --fix) |

Examples:

```
keylatch doctor
keylatch doctor --json
keylatch doctor --fix
keylatch doctor --paths
```

#### `keylatch doctor vm`

Check that a VM set up with setup vm still works.

```
keylatch doctor vm <name>
```

```text
Run the checks of setup vm for one VM and stop at the first that fails, with one
thing to run next: Keylatch is running here, GitHub is connected, this computer
reaches the VM, the connection is up, the VM reaches Keylatch, its token and
certificate are accepted, and git ls-remote works for each repository. Nothing
is changed and nothing is asked.
```

Examples:

```
keylatch doctor vm devbox
```

### `keylatch gateway`

Run the local gateway and manage its tokens.

```
keylatch gateway
```

```text
The gateway serves provider requests with a credential the caller never sees.
'keylatch gateway up' starts it (creating its signing key and settings the first
time) and 'keylatch gateway apply' changes all of its configuration from a file:
connections, proxy listeners and mint policy. 'keylatch gateway egress serve'
runs a per-job egress session for one job.
```

Examples:

```
keylatch gateway up
keylatch gateway status
keylatch gateway token create ci-bot --ttl 1h
```

#### `keylatch gateway apply`

Make the gateway's settings match a desired-state file.

```
keylatch gateway apply [flags]
```

```text
Reads one desired-state file (schema_version 1, see docs/gateway-apply.md) and makes the
operator config match it exactly:

  - listen, allow_source, allow_any_source and github_mint (gateway.service);
  - for each connection in the file, its mint.github_app policy and its proxy listeners,
    with exactly the installations, repositories and permissions listed;
  - proxy listeners of connections missing from the file are removed.

Nothing else in the config changes. The command prints the difference, writes the config
atomically, and restarts keylatch-gateway.service when it is active and something changed.
A second run with the same file changes nothing. -f - reads the file from stdin.

Any change to those settings (listen, sources, the mint policy, listeners, installations,
repositories, permissions, allow_private_host) needs a human at a terminal to approve it, and
an AI session is refused. A file that changes nothing is not asked about, and --dry-run never
asks. Approval reads the terminal, so use a file rather than -f - for a change.
```

| Flag | Default | Description |
|------|---------|-------------|
| `--dry-run` |  | print the difference and change nothing |
| `-f`, `--file` |  | desired-state file (JSON, schema_version 1); - for stdin (required) |
| `--no-restart` |  | write the config but do not restart the service |

Examples:

```
keylatch gateway status --json   # the "config" member is what is configured today, in the form apply -f takes
keylatch gateway apply -f gateway.json --dry-run
keylatch gateway apply -f gateway.json
```

#### `keylatch gateway down`

Stop the gateway, or remove its OS service.

```
keylatch gateway down [flags]
```

```text
Stop the running gateway. With --service, stop and remove the OS service
instead; the gateway settings and credentials are kept.
```

| Flag | Default | Description |
|------|---------|-------------|
| `--force` |  | signal the PID even when process identity could not be verified |
| `--service` |  | stop and remove the gateway's OS service |

Examples:

```
keylatch gateway down
keylatch gateway down --service
```

#### `keylatch gateway egress`

Run and inspect per-job egress sessions.

```
keylatch gateway egress
```

```text
An egress session gives one job a network path with an allowlist, a lifetime
and a credential cap. Allowlisted hosts get an opaque tunnel; hosts a provider
binding names get their placeholder swapped for the real credential. The job
reaches the session only through a unix socket.
```

Examples:

```
keylatch gateway egress serve --policy /etc/keylatch/egress.yaml --listen unix:/run/keylatch/job.sock --control unix:/run/keylatch/job-control.sock
keylatch gateway egress inspect --control unix:/run/keylatch/job-control.sock
```

##### `keylatch gateway egress inspect`

Print a running egress session's stats, policy or a host check as JSON.

```
keylatch gateway egress inspect --control unix:<path> [--check <host[:port]> [--resolve]] [--policy] [flags]
```

```text
Ask a running session on its control socket. By default it prints the stats
document. With --policy it prints the policy in force: the allowlist, the hosts
that get a credential, the lifetime and the blocked ranges. With --check it
prints what a connection to host[:port] would meet; --resolve adds the
session's own name resolution and the blocked addresses, without connecting.
```

| Flag | Default | Description |
|------|---------|-------------|
| `--check` |  | host[:port] to check against the policy |
| `--control` |  | unix:&lt;path&gt; of the session's control socket |
| `--policy` |  | print the policy in force |
| `--resolve` |  | with --check, resolve the name and report blocked addresses |

Examples:

```
keylatch gateway egress inspect --control unix:/run/keylatch/job-control.sock
keylatch gateway egress inspect --control unix:/run/keylatch/job-control.sock --policy
keylatch gateway egress inspect --control unix:/run/keylatch/job-control.sock --check registry.npmjs.org --resolve
```

##### `keylatch gateway egress serve`

Serve one egress session until it ends.

```
keylatch gateway egress serve --policy <file> --listen unix:<path> --control unix:<path> [flags]
```

```text
Read the policy file, open the session and serve it in the foreground, for a
service manager to supervise. The job's connections arrive on --listen; the
supervisor reads stats, switches the allowlist and closes the session on
--control. The session ends at its TTL, on a close request, on SIGINT or
SIGTERM, or when a placeholder or decoy is sent where it must not go.

One JSON line with the session id and expiry is printed when the sockets are
ready, and the final stats document when the session ends. The session
refuses to start without an audit log. Exit status is 3 when the session was
suspended. Needs Linux or macOS.
```

| Flag | Default | Description |
|------|---------|-------------|
| `--control` |  | unix:&lt;path&gt; of the control socket |
| `--listen` |  | unix:&lt;path&gt; the job's connections arrive on |
| `--policy` |  | policy file (YAML or JSON) |

Examples:

```
keylatch gateway egress serve --policy /etc/keylatch/egress.yaml --listen unix:/run/keylatch/job.sock --control unix:/run/keylatch/job-control.sock
```

#### `keylatch gateway logs`

Show gateway logs.

```
keylatch gateway logs [flags]
```

```text
Print the gateway's log; with --follow, keep printing new lines.
```

| Flag | Default | Description |
|------|---------|-------------|
| `--follow` |  | follow log output (tail mode) |

Examples:

```
keylatch gateway logs
keylatch gateway logs --follow
```

#### `keylatch gateway status`

Show gateway running state and effective settings (value-free).

```
keylatch gateway status [flags]
```

```text
Show whether the gateway is running and its effective settings, without any
value. With --json the output also carries "config", the settings in
the form "gateway apply -f" takes, and, when a proxy listener is configured, the proxy CA
certificate. On Linux, --check-backend also checks that the service unit can reach
the backend. It also says whether the audit log is on; "audit: off" means the
running gateway was started with --no-audit.
```

| Flag | Default | Description |
|------|---------|-------------|
| `--check-backend` |  | also check that the installed service unit can reach the backend (Linux) |
| `--json` |  | print the effective settings (listen, allow_source, github_mint, proxy listeners, CA fingerprint and certificate) as JSON; no secrets |

Examples:

```
keylatch gateway status
keylatch gateway status --json
```

#### `keylatch gateway token`

Manage gateway tokens.

```
keylatch gateway token
```

```text
Gateway tokens are signed, scoped session tokens. A token carries an actor name and the
capabilities given with --allow, nothing else; the gateway checks it on every request.

  keylatch gateway token create devbox-mint --allow github.mint --out ~/.config/devbox/mint-token
  keylatch gateway token list
  keylatch gateway token revoke devbox-mint
```

Examples:

```
keylatch gateway token create ci-bot --ttl 1h --renewable-for 720h --out token
keylatch gateway token list
keylatch gateway token revoke ci-bot --all
```

##### `keylatch gateway token create`

Mint a new gateway token.

```
keylatch gateway token create ACTOR [flags]
```

```text
Mint a gateway token for ACTOR with the capabilities given by --allow (none by default).

Where the token goes:
  (default)   printed on stdout with its id, accessor and expiry
  --quiet     only the token, on one line, for a pipe or $(...)
  --out FILE  written to FILE alone (atomically, mode 0600; a missing parent directory is
              created 0700; a symlink or non-regular FILE is refused); stdout shows only
              the id, accessor and expiry
  --save      also stored in the configured backend at default/gateway/ACTOR/token, replacing
              that actor's previous saved token; revoke removes it again

--renewable-for DURATION lets the token live on while it is used: use moves its expiry
forward, never past DURATION from now, and the actor and capabilities stay the same.

With --out or --save the token is not printed. Any capability needs your approval.
```

| Flag | Default | Description |
|------|---------|-------------|
| `--allow` |  | capability to allow, repeatable (e.g. github.mint, openrouter.chat) |
| `--max-uses` |  | maximum uses (0=unlimited) |
| `--out` |  | write the token alone to this file (atomic, mode 0600) instead of printing it |
| `--renewable-for` |  | let the token live on while it is used, for at most this long from now (up to 8760h); the actor and capabilities stay the same |
| `--save` |  | also store the token in the configured backend at default/gateway/ACTOR/token |
| `--ttl` | `10m` | token lifetime, 1s to 1h (e.g. 10m, 1h) |

Examples:

```
keylatch gateway token create devbox-mint --allow github.mint --out ~/.config/devbox/mint-token
keylatch gateway token create ci --allow github.mint --ttl 30m --quiet
keylatch gateway token create devbox --allow github.proxy --save
keylatch gateway token create devbox-mint --allow github.mint --ttl 1h --renewable-for 720h --out ~/.config/devbox/mint-token
```

##### `keylatch gateway token list`

List active gateway tokens (no token values).

```
keylatch gateway token list [flags]
```

```text
List the gateway tokens with their actor, capabilities, expiry and, for a
renewable token, the limit it can live to. Never a token value.
```

| Flag | Default | Description |
|------|---------|-------------|
| `--json` |  | output as JSON |

Examples:

```
keylatch gateway token list
keylatch gateway token list --json
```

##### `keylatch gateway token revoke`

Revoke gateway tokens by id, accessor (or its listed prefix) or actor.

```
keylatch gateway token revoke ID|ACCESSOR|ACTOR [flags]
```

```text
Revoke a gateway token, and the tokens derived from it, by its id, its accessor, the
accessor prefix 'gateway token list' prints (8 or more characters), or its actor name.

When an actor has several active tokens they are listed and nothing is revoked unless
--all (revoke every one) or --keep-newest (revoke all but the most recent) is given.
A token stored with 'create --save' also loses its backend entry, unless a newer saved
token of the same actor replaced it.
```

| Flag | Default | Description |
|------|---------|-------------|
| `--all` |  | revoke every active token that matches |
| `--keep-newest` |  | revoke every matching token but the most recently issued |

Examples:

```
keylatch gateway token revoke devbox-mint
keylatch gateway token revoke devbox-mint --keep-newest
keylatch gateway token revoke 3f9c2a1b
```

#### `keylatch gateway up`

Start the gateway, creating its signing key and settings on first use.

```
keylatch gateway up [flags]
```

```text
Start the local gateway. The first run creates the signing key and the gateway
settings; later runs keep them. With --service, install and start the gateway as
an OS service instead (a systemd user unit on Linux, a LaunchAgent on macOS).

While the audit log cannot record, the gateway refuses every request with 503
audit_unavailable. --no-audit turns that protection off on purpose: the gateway
then serves credentials without recording them and without refusing when the log
is unavailable. It needs a human at the terminal and runs in the foreground only,
and "gateway status" reports "audit: off" while it runs.
```

| Flag | Default | Description |
|------|---------|-------------|
| `--backend-credential` |  | &lt;cred-name&gt;=&lt;ENV_VAR&gt;, repeatable: export the systemd credential &lt;cred-name&gt; from $CREDENTIALS_DIRECTORY as ENV_VAR (a variable a backend reads a secret from) before the backend opens |
| `--budget-per-day` |  | default budget: most requests one actor may make through the gateway in any 24 hours, across all connections; kept across restarts; applies only where no policy rule with a budget matches the request, since a rule's budget replaces it (0 = none) |
| `--budget-per-hour` |  | default budget: most requests one actor may make through the gateway in any hour, across all connections; kept across restarts; applies only where no policy rule with a budget matches the request, since a rule's budget replaces it (0 = none) |
| `--detach` |  | run gateway as a background process |
| `--force` |  | when the gateway appears to be running, verify process identity and recover from a stale PID file if it doesn't match a keylatch process |
| `--no-audit` |  | start without an audit log (needs a human at the terminal; foreground only) |
| `--port` | `7878` | port to listen on |
| `--proxy-listen` |  | GitHub-injecting CONNECT proxy as &lt;ip:port&gt;=&lt;github-app connection&gt;, repeatable (one listener per installation); needs a matching proxy.github entry in the operator config |
| `--service` |  | install and start the gateway as an OS service instead of running it here |
| `--unsafe-bind-all` |  | allow non-loopback bind (non-LLM sessions only) |

Examples:

```
keylatch gateway up
keylatch gateway up --detach
keylatch gateway up --service
```

### `keylatch help`

Help for a command, or a reference topic.

```
keylatch help [command|topic]
```

```text
Print help for a command, or an inline reference for a topic.

Topics:

  modes            The five runtime modes
  security         The security model in six lines
  backends         Backend capabilities matrix
  providers        Registered providers with category, preferred mode and live-proven status
  troubleshooting  Top issues, the KL- error codes and keylatch doctor
```

Examples:

```
keylatch help run
keylatch help policy allow
keylatch help modes
```

### `keylatch policy`

Decide who may use which connection.

```
keylatch policy
```

```text
Policy decides which callers may use which connections, and how: rules, short
lived grants and the access requests waiting for a decision. The default policy
(created by 'keylatch setup') lets only a human use a connection.
```

Examples:

```
keylatch policy list
keylatch policy allow npm --as host
keylatch policy check agent openai
```

#### `keylatch policy allow`

Allow a caller kind or an actor to use a connection.

```
keylatch policy allow <connection> --as <kind> | <actor> <connection> [flags]
```

```text
With --as, set callers.<kind> of the connection's policy document to allow,
creating the document if the connection has none. --runtime names runtimes
(gateway, placeholder, adapter, minted, contained) to add to the ones the kind
already has, which are its defaults when the entry names none; --ttl sets the session cap.
Whatever the flags do not set stays as it is, and the command prints what it
kept. A host caller, a process outside any agent scope, is denied by the default
policy; this is the command that lets it use a connection.

Needs a human at a terminal. With the system broker installed the change goes to
the broker's signed policy and asks for your presence, which shows what the
change widens.

Without --as, append an allow rule for an actor to the rules file.

--ttl makes the allowance short-lived. With --max-requests the allowance is a
grant that ends after that many uses (and at the end of --ttl, when given); a grant
takes --capability, --command and --cwd, but not --approval, --runtime or --note.
```

| Flag | Default | Description |
|------|---------|-------------|
| `--approval` |  | require approval token |
| `--as` |  | caller kind to allow: agent, host, service or human |
| `--capability` | `inject` | capability to allow |
| `--command` |  | command glob pattern |
| `--cwd` |  | CWD glob pattern |
| `--max-requests` |  | end the allowance after this many uses (a grant) |
| `--note` |  | free-text note |
| `--runtime` |  | runtime modes: with --as, the runtimes the kind may use (gateway, placeholder, adapter, minted, contained); in the rules form, a runtime filter |
| `--ttl` |  | maximum TTL (e.g. 1h) |

Examples:

```
keylatch policy allow npm --as host
keylatch policy allow ci-bot openai --ttl 1h
keylatch policy allow ci-bot openai --ttl 15m --max-requests 5
```

#### `keylatch policy approvals`

List pending access requests and approve or deny them.

```
keylatch policy approvals [--approve <id> | --deny <id>] [flags]
```

```text
List the access requests waiting for a decision, or decide one with --approve
or --deny. Deciding needs a human at a terminal and the approver passphrase; the
first time, you are asked to choose one. --deny --all denies every pending
request (asking first unless --yes).
```

| Flag | Default | Description |
|------|---------|-------------|
| `--all` |  | deny all pending approvals |
| `--approve` |  | approve the request with this id |
| `--deny` |  | deny the request with this id |
| `--json` |  | output as JSON array |
| `--reason` |  | reason for the approval (recorded in approval record) |
| `--yes` |  | skip confirmation prompt when using --all |

Examples:

```
keylatch policy approvals
keylatch policy approvals --approve 7c1f --reason "weekly report"
keylatch policy approvals --deny 7c1f
```

#### `keylatch policy check`

Dry-run a policy decision (read-only; safe in LLM sessions).

```
keylatch policy check <connection> --as agent|host|service|human [--runtime <r>] [--action <a>] [-- <cmd...>]
  check <actor> <connection> [-- <cmd...>] [flags]
```

```text
Dry-run the decision keylatch would make, with the same code run, call and the
gateway use. Nothing is changed and no presence is needed.

With --as, the first form asks what a caller of that kind may do with the
connection. The second form evaluates the rules file for an actor.
```

| Flag | Default | Description |
|------|---------|-------------|
| `--action` | `inject` | capability asked for (with --as) |
| `--actor` |  | rules-file actor to check as (with --as; default inferred) |
| `--as` |  | caller kind to check as: agent, host, service or human |
| `--capability` | `inject` | capability to check (rules form) |
| `--json` |  | output as JSON |
| `--runtime` |  | runtime mode of the request (with --as) |

Examples:

```
keylatch policy check agent openai
keylatch policy check --as host --runtime gateway npm
```

#### `keylatch policy deny`

Deny a caller kind, or remove a rule, a grant or an active token.

```
keylatch policy deny <connection> --as <kind> | <id> [flags]
```

```text
Deny a caller kind the use of a connection (--as agent|host|service|human), or
remove what <id> names: a grant, a policy rule or an active scoped token.
With --all, revoke every active token, or the tokens of one --actor; you are
asked to confirm unless --yes is given. Needs a human at a terminal.
```

| Flag | Default | Description |
|------|---------|-------------|
| `--actor` |  | filter --all to tokens for this actor ID |
| `--all` |  | revoke all active tokens |
| `--as` |  | caller kind to deny: agent, host, service or human (required) |
| `--json` |  | output as JSON |
| `--yes` |  | skip confirmation prompt (use with --all) |

Examples:

```
keylatch policy deny npm --as host
keylatch policy deny 3f1c2e8a-7d1e-4a52-9a0c-0d2b1d8f6a11
keylatch policy deny --all --actor ci-bot --yes
```

#### `keylatch policy explain`

Explain what policy decides for a connection or a command.

```
keylatch policy explain [<connection>] [-- <command> [args...]] [flags]
```

```text
Explain what policy decides for a connection, or, with a command after --, how
a run of that command would be treated: which rule applies, which runtime mode
is chosen and why. It changes nothing and reads no value.
```

| Flag | Default | Description |
|------|---------|-------------|
| `--actor` |  | report for this actor only |
| `--cwd` |  | evaluate for this working directory (default: current directory) |
| `--runtime` |  | ask about a specific runtime (gateway, placeholder, adapter, minted, contained); never relaxes policy |

Examples:

```
keylatch policy explain openai
keylatch policy explain openai -- python script.py
```

#### `keylatch policy list`

List policy rules and grants.

```
keylatch policy list [flags]
```

```text
List the policy rules, then the grants (short-lived allowances made with
'policy allow --ttl'). With --json the output is one object with "rules" and
"grants". Expired and revoked grants are hidden unless asked for.
```

| Flag | Default | Description |
|------|---------|-------------|
| `--include-expired` |  | include expired grants |
| `--include-revoked` |  | include revoked grants |
| `--json` |  | output as JSON |

Examples:

```
keylatch policy list
keylatch policy list --json --include-expired
```

### `keylatch run`

Run a command, an action or an agent with Keylatch credentials.

```
keylatch run [<connection>] [-- <command> [args...]] [flags]
```

```text
Run a command with a connection's credentials, call one provider action, or
start an agent harness in a registered session.

  run <connection> -- <command>   run the command; the connection's template picks the
                                  runtime mode and Keylatch mints credentials as needed
  run <connection> --action NAME  call one named action of the provider; no child process
  run --agent <harness> [-- args] start the harness from your own terminal, signed as an
                                  agent session so every process it starts is classified
                                  as an agent; needs no connection

--runtime overrides the mode the template picks; see 'keylatch help modes'.
'keylatch setup agent <harness>' offers a shell alias or a wrapper so typing the
harness name starts it through run --agent.
```

| Flag | Default | Description |
|------|---------|-------------|
| `--account` |  | account name (multi-account providers) |
| `--action` |  | call this provider action instead of starting a child process |
| `--agent` |  | start this agent harness (claude-code, codex, cursor, gemini-cli, opencode, aider, copilot-cli) in a registered session |
| `--allow` |  | allow this command prefix for this run only; repeat or comma-separate (blocked in LLM sessions) |
| `--clean-env` |  | exec the child with a minimal env (PATH, HOME, USER, SHELL, TERM, LANG + injected vars) |
| `--database` |  | adapter runtime: database used when the client names none (default postgres) |
| `--db-user` |  | adapter runtime: database role the adapter authenticates as (default postgres) |
| `--dry-run` |  | show what would be injected and executed without running the command |
| `--extra` |  | preserve these env vars when using --clean-env (comma-separated or repeated) |
| `--include-headers` |  | append a trailing headers JSON line (Authorization stripped) |
| `--json` |  | output dry-run plan as JSON (requires --dry-run) |
| `--machine-key` |  | credential file written by 'keylatch broker machine add' (with --remote) |
| `--mode` |  | operating mode (standard, canary, custom); overrides config file and KEYLATCH_MODE env var |
| `--namespace` | `default` | vault namespace |
| `--no-daemon-start` |  | do not auto-start keylatchd if it is not running |
| `--param` |  | action parameter as key=value (repeat for multiple) |
| `--permission` |  | minted GitHub App token: a permission as name=level, repeatable; needs keylatchd |
| `--remote` |  | host:port of a system broker's machine listener; the call runs there |
| `--repo` |  | minted GitHub App token: the one repository (owner/name) it may reach; needs keylatchd |
| `--runtime` |  | runtime mode (default: the connection template's preferred mode — run 'keylatch help modes' to see all options) |
| `--target` |  | adapter runtime: database host:port the connection's adapter hosts cover |

Examples:

```
keylatch run openai -- python script.py
keylatch run github --runtime gateway -- gh pr list
keylatch run openai --action list-models --json
keylatch run --agent claude-code -- --resume
```

### `keylatch setup`

Guided first run: vault, provider, broker, agents, check, test request.

```
keylatch setup [flags]
```

```text
setup walks you through the first run in six steps and can be re-run: a step
that is already done shows as done and is not asked again.

  1. vault    choose where keys are kept: the OS keychain, 1Password or Bitwarden
  2. connect  search the catalog, pick a provider, point to an item in your vault
              or paste the key (nothing is shown as you type), then one test call
  3. broker   install the system broker, which moves keys out of your account
  4. agents   install the guard and the state read denies into each agent harness
              found, with the diff shown, and offer to start it through run --agent
  5. check    run doctor and show only what failed, with the command that fixes it
  6. try      print one keylatch run command that makes a request, and run it on
              request

Unattended use: each prompt has a flag with the same choices. --yes accepts the
default of every prompt and never asks; the other flags answer one prompt each.
Without --yes, --non-interactive runs only the steps whose flags are given. The
vault is always needed: pass --vault, or have one set up already. With --yes and
no --vault the vault is the OS keychain: an unattended run never picks a
password manager for you.

  keylatch setup --vault keychain --connect openrouter --from-env --agents claude-code --broker=no --yes

An unattended run never changes a vault that is already set up, nor the
Bitwarden server or organization, unless you pass --force; inside an AI session
it never does. It installs each agent's guard and read denies but does not write
the shell alias or the wrapper: run keylatch setup agent <name> for that.

--yes prints the test command and does not run it, because it makes a network
request to the provider; run the printed command yourself. When the default
policy would refuse that command, the result also holds "allow", the command
that permits it; it asks for your presence, so run it in a terminal. An
interactive run offers it, with No as the default.

A run that never prompts writes one JSON object as the last line of stderr and
nothing to stdout:

  {"ok":true,"vault":"keychain","policy":"created","steps":[{"id":"vault","status":"done",...}],
   "doctor":{"ok":true,"fail":0,"warn":0},"try":"keylatch run <connection> -- ...",
   "allow":"keylatch policy allow <connection> --as host --runtime gateway","warnings":[...]}

On a failure "error" holds the code, a message and
the "next" command to run. "vault" names the vault in use, "doctor" appears when
the check ran, and "try" and "allow" appear when there is a command to run.

--broker=yes installs the system broker without asking, --broker=no skips it and
--broker=auto (the default) asks a person and otherwise prints the command to
run later. sudo asks for your password, unless this account has passwordless sudo. Then anything running as you can install or remove the broker without one. --broker=yes needs a terminal and refuses to run from an AI
session. Where the broker cannot run (Linux without systemd, WSL 2), setup says
why and finishes in in-user mode.

A secret for --connect comes from --from-env (the provider's own environment
variable, such as OPENAI_API_KEY) or --stdin-field <name>=@- with the key piped
in on standard input. A value written on the command line is refused, since
other processes on the machine can read it.

Exit codes:
  0  success
  1  user error (missing answer, invalid flag, key not found)
  2  security block (AI session, or a vault change from one)
  5  operation failed (vault, provider, agents or check)
```

| Flag | Default | Description |
|------|---------|-------------|
| `--advanced` |  | also name the vaults that setup vault can set up |
| `--agents` |  | agent harnesses to set up, comma-separated (for example claude-code,codex) |
| `--broker` | `auto` | install the system broker: auto (ask; without a prompt, print the command), yes or no |
| `--config` |  | path to keylatch.yaml config file |
| `--connect` |  | provider to connect (a catalog id) |
| `--force` |  | re-run every step even if it is already done |
| `--from-env` |  | read the key from the provider's own environment variable (for example OPENAI_API_KEY) |
| `--namespace` |  | default vault namespace, or &lt;namespace&gt;=&lt;collection&gt; to place that namespace's items in a Bitwarden organization collection (repeatable) |
| `--no-daemon-start` |  | skip gateway start (useful in CI or restricted environments) |
| `--non-interactive` |  | fail instead of prompting when required fields are missing |
| `--organization-id` |  | Bitwarden organization ID |
| `--server` |  | Bitwarden server URL for a self-hosted or Vaultwarden server (https only) |
| `--stdin-field` |  | supply a field as &lt;name&gt;=@-; the value is read from standard input |
| `--vault` |  | vault to keep keys in: keychain, 1password or bitwarden |
| `--yes` |  | accept the default of every prompt and never ask |

Examples:

```
keylatch setup
keylatch setup --vault keychain --connect openrouter --from-env --agents claude-code --broker=no --yes
keylatch setup vault bitwarden
keylatch setup agent claude-code
keylatch setup broker
keylatch setup github
keylatch setup vm me@devbox
keylatch setup ci --provider github-actions
keylatch setup docker
keylatch setup docker --agent my-agent
keylatch setup devcontainer
```

#### `keylatch setup agent`

Wire an agent harness to Keylatch.

```
keylatch setup agent <name> [flags]
```

```text
Wire an agent harness to Keylatch: the pre-tool guard hook, the MCP server and
the rules block that tells the agent to use 'keylatch run' and never to ask for
keys. Every file is saved as <name>.keylatch.bak before it changes; --dry-run
prints the diff and writes nothing.

After the install it offers to start the harness through 'keylatch run --agent',
so typing its name (for example claude) always starts a registered agent
session: a shell alias for bash, zsh, fish or the PowerShell profile, or a
wrapper script on PATH. You see the diff first and can decline. The harness's
absolute path is recorded, so the wrapper never finds itself.

--remove undoes all of it: the files the install wrote, the alias or wrapper
and the recorded path.

Harnesses:
  claude-code  PreToolUse hook in ~/.claude/settings.json
  codex        PreToolUse hook in ~/.codex/hooks.json
  cursor       beforeShellExecution, beforeReadFile, beforeMCPExecution hook in ~/.cursor/hooks.json
  gemini-cli   BeforeTool hook in ~/.gemini/settings.json
  opencode     tool.execute.before hook in ~/.config/opencode/plugins/keylatch-guard.ts
  copilot-cli  preToolUse hook in ~/.copilot/hooks/keylatch-guard.json
  antigravity  PreToolUse hook in ~/.gemini/config/hooks.json
  windsurf     pre_run_command, pre_read_code, pre_write_code, pre_mcp_tool_use hook in ~/.codeium/windsurf/hooks.json
  aider        launch only: keylatch run --agent aider
  goose        launch only: keylatch run --agent goose
```

| Flag | Default | Description |
|------|---------|-------------|
| `--all` |  | every harness found on this machine |
| `--config-dir` |  | also install into this Claude Code configuration directory; repeatable (claude-code only) |
| `--diff` |  | show diff against current config |
| `--dry-run` |  | print a unified diff of every change and write nothing |
| `--force` |  | overwrite existing config (blocked inside LLM sessions) |
| `--guard` |  | install the pre-tool hook |
| `--mcp` |  | register the MCP server |
| `--mcp-proxy` |  | also register a remote MCP server behind 'keylatch mcp proxy', as &lt;connection&gt;=&lt;url&gt;; repeatable |
| `--mode` | `mcp` | profile mode: mcp\|run\|gateway |
| `--namespace` | `default` | vault namespace |
| `--project` |  | write the current project's files instead of the user's |
| `--remove` |  | remove what setup agent wrote for this harness |
| `--rules` |  | write the rules block |
| `--sandbox` |  | merge Keylatch's sandbox settings into Claude Code's settings (never part of the default set) |
| `--upgrade` |  | refresh installed entries in place: new binary path, matcher and timeout |

Examples:

```
keylatch setup agent claude-code --dry-run
keylatch setup agent claude-code
keylatch setup agent claude-code --remove
keylatch setup agent --all
```

#### `keylatch setup broker`

Install the system broker and enrol presence.

```
keylatch setup broker [flags]
```

```text
Install the system broker (needs root or an administrator): on Linux the
keylatch system user and the systemd units, on macOS the LaunchDaemon and the
presence right, on Windows the keylatch service. Then enrol presence where the
platform supports it (a Windows Hello gesture); on other platforms that step
does not apply and is skipped. Run it once, then 'keylatch broker adopt' moves
your secrets into the broker.
```

| Flag | Default | Description |
|------|---------|-------------|
| `--key-file` |  | PEM public key of the user's Windows Hello key |
| `--user` |  | account whose presence key to enroll |

Examples:

```
sudo keylatch setup broker
keylatch broker adopt
```

#### `keylatch setup ci`

Write the CI configuration, or exchange the job identity inside a CI job.

```
keylatch setup ci [flags]
```

```text
Without exchange flags, write a keylatch.yaml skeleton and print a GitHub
Actions workflow (with --write, save it to .github/workflows/keylatch-ci.yml).
Safe to re-run; an existing keylatch.yaml is kept unless --force is given.

Inside a CI job, or with --provider, --audience, --env-file or --token-env, verify
the job's OIDC token against the ci.trust entries in the operator's config and
scope the later keylatch commands in the job to the trusted connections. The
token is never printed.
```

| Flag | Default | Description |
|------|---------|-------------|
| `--audience` |  | audience the job's token carries; defaults to the only trust entry's |
| `--config` |  | output path for keylatch.yaml (default: ./keylatch.yaml) |
| `--env-file` |  | file to append KEYLATCH_CI_SESSION to; GITHUB_ENV on GitHub Actions |
| `--force` |  | overwrite existing files |
| `--provider` |  | CI provider: github-actions or gitlab (required) |
| `--token-env` | `KEYLATCH_CI_ID_TOKEN` | variable holding the job's ID token (gitlab) |
| `--write` |  | write GitHub Actions snippet to .github/workflows/keylatch-ci.yml |

Examples:

```
keylatch setup ci --write
keylatch setup ci --provider github-actions --audience keylatch
```

#### `keylatch setup devcontainer`

Let the dev container of this folder use Keylatch.

```
keylatch setup devcontainer
```

```text
Connect the running dev container of the folder you are in to the Keylatch
gateway in Docker (set up with 'keylatch setup docker'). It joins the
container to Keylatch's network, puts a pass in a file only the container's
user can read, adds one marked block to that user's shell profile, and sends
a test request from inside the container. It changes nothing in your project,
so teammates without Keylatch are not affected.

Start the dev container as usual first. After you rebuild it, run this again.
Each container gets a pass of its own. The pass keeps working while it is used, for up to 30 days. It ends after an hour unused; running the command again renews it.
Once it has ended, requests from the container are refused until you run this
command again. A container that can control Docker is refused.
```

Examples:

```
keylatch setup devcontainer
```

#### `keylatch setup docker`

Run Keylatch in Docker and check that it works.

```
keylatch setup docker [flags]
```

```text
Run the gateway in Docker. It asks where you keep your keys, takes your vault
login and your OpenRouter key at hidden prompts, starts the gateway, and sends
one real request through it. The vault login goes into a Docker volume that
only the gateway container can read; nothing secret goes in a command line or
a file on this computer. Run it again at any time: it skips what is done.

With --agent, connect a container that is already running instead: it joins
Keylatch's network, gets a pass of its own in a file only its user can read and
one marked block in that user's shell profile, and sends a test request from
inside. A container that can control Docker is refused. The pass keeps working while it is used, for up to 30 days. It ends after an hour unused; running the command again renews it.
```

| Flag | Default | Description |
|------|---------|-------------|
| `--agent` |  | connect this running container to Keylatch |

Examples:

```
keylatch setup docker
keylatch setup docker --agent my-agent
```

#### `keylatch setup github`

Connect a GitHub App for your repositories.

```
keylatch setup github [flags]
```

```text
Connect GitHub once. Your browser opens on GitHub, where you press "Create GitHub
App" and then choose the repositories your agents may use. Keylatch keeps the
App's private key in your vault; it is never written to a file, printed or put
in a command.

The App is yours and asks for the least it needs: read and write on contents
and pull requests, read on metadata, nothing else, and no webhook. Each
repository is tried with a short-lived token that is revoked at once.

An App that belongs to your own account can be installed on your own account
only. For repositories of an organization, run this as an organization owner
with --org so the organization owns the App.

Run it yourself in a terminal on a computer with a web browser. If GitHub is
already connected, nothing is replaced unless you pass --replace.
```

| Flag | Default | Description |
|------|---------|-------------|
| `--org` |  | create the App under this GitHub organization (you must be an owner) |
| `--replace` |  | connect a new App in place of the stored connection (asks for your approval) |

Examples:

```
keylatch setup github
keylatch setup github --org acme
```

#### `keylatch setup sbx`

Give a Docker Sandbox a GitHub pass for one repository.

```
keylatch setup sbx <sandbox>
```

```text
Give a Docker Sandbox (sbx) access to one GitHub repository without the agent in
the sandbox ever seeing a token. You choose the repository and approve once.
Keylatch then registers a helper with Docker Sandboxes. Every time the sandbox
needs GitHub, Docker Sandboxes runs the helper on this computer, the helper
asks the Keylatch gateway for a one-hour token for that repository only, and
Docker Sandboxes puts it into the sandbox's GitHub requests itself.

What this does not give you: Keylatch cannot check or record each request the
sandbox makes with the token, because Docker Sandboxes sends them. A program
that runs as you on this computer may be able to run the helper and get a
token for the same repository. The helper refuses an AI agent session, but
that is not a boundary against a program that hides what it is.

The sandbox keeps a pass for an hour without use. If it was unused longer, the
helper prints nothing and says to run this command again. GitHub must be
connected first; this command starts that when it is not. The gateway must be
running with its GitHub mint connection set, and its mint_policy must accept
the pass: either you approve with polkit, Touch ID or Windows Hello, or the
policy lists "human" in its callers. This is checked before you are asked.
With the pass the sandbox can read and change code and pull requests in that
repository. Run it yourself in a terminal.
```

Examples:

```
keylatch setup sbx my-sandbox
```

#### `keylatch setup vault`

Choose, sign in to or switch the credential vault.

```
keylatch setup vault [<vault>] [<service>] [flags]
```

```text
Choose the vault Keylatch keeps credentials in, sign in to it, and move items
between vaults.

  setup vault                       list the vaults and their support tier
  setup vault keychain              keep credentials in this computer's OS keychain
  setup vault bitwarden             unlock Bitwarden or Vaultwarden (--ttl sets how long)
  setup vault bitwarden <service>   store a service credential in Bitwarden
                                    (--field names the item field, --from-stdin reads it)
  setup vault 1password [<service>] check 1Password sign-in, or store a credential
                                    (op --ref NAME stores the 1Password
                                    service-account credential like a remote vault)
  setup vault <vault>               log in to a remote vault (op, vault, awssm, sops);
                                    --ref names where the credential is kept
  setup vault file                  create the configuration directory and keyring
                                    (--kek chooses how the key is kept, --force re-creates it)

--to bw|op|broker moves the items of --map's inventory into that vault: it makes
the plan unless --plan names one, then imports it; --dry-run compares and writes
nothing, --manifest-out records a keyed hash per item and --passphrase-stdin
reads the recovery passphrase.
```

| Flag | Default | Description |
|------|---------|-------------|
| `--dry-run` |  | plan steps without writing any files |
| `--field` | `api_key` | field name to set in the Bitwarden item |
| `--force` |  | destroy existing keyring and re-initialize (prompts for confirmation) |
| `--from-stdin` |  | read the secret value from stdin instead of interactive prompt |
| `--json` |  | output plan as JSON |
| `--kek` |  | how the vault key is held: keystore or passphrase (default: keystore, then passphrase when no keyring is usable) |
| `--manifest-out` |  | write a keyed-hash manifest of the imported items here |
| `--map` |  | the map the plan was made from; the plan may only use its sources (required) |
| `--passphrase-stdin` |  | read the recovery passphrase from standard input |
| `--plan` |  | plan file from 'migrate inventory' (required) |
| `--ref` |  | name to store the credential under (default: the backend id) |
| `--to` |  | target backend: bw, op or broker (required) |
| `--ttl` | `0s` | how long the session remains valid (default: bw.session_ttl, else 1h; at most 8h) |

Examples:

```
keylatch setup vault
keylatch setup vault bitwarden
keylatch setup vault vault --ref vault-prod
keylatch setup vault --to broker --map map.yaml --dry-run
```

#### `keylatch setup vm`

Let a Linux VM use your GitHub repositories without holding a GitHub token.

```
keylatch setup vm <destination> [flags]
```

```text
Let git and gh on a Linux VM reach GitHub through this computer. The VM never holds
a GitHub token: it holds a Keylatch token that works only through a connection
from this computer, and that stops working after an hour without use.

The destination is user@host, or a name from your ssh configuration. The VM needs
only sh, git and an OpenSSH server (8.0 or newer); no root and no firewall change.
You sign in with your own ssh setup; your ssh agent is not forwarded. Setup first only
looks, then asks for your consent, which lists what will be added. Only then does
Keylatch make a key of its own for this VM, which the VM allows to open one port on
its loopback and to run one script that reports, and nothing else. A background
service on this computer (a systemd user unit, or a LaunchAgent on macOS) keeps
that connection up; keep this computer on while the VM works.

The VM gets its own listener on this computer, limited to the repositories you
choose, so it cannot use another VM's repositories. The connection stays on
loopback on both sides. The token is limited to the VM's repositories. A user of the VM can still
connect to the VM's side of it, or listen on that port first and read the token
from the request, so keep other people off the VM.

Setup ends only after git ls-remote worked on the VM for each chosen repository.
Run it again to renew a token that expired, or with --choose to pick other
repositories. Remove a VM by hand: stop and delete the keylatch-vm-<host>
service, delete the guest's ~/.config/keylatch and the include.path line in its
~/.gitconfig, remove the keylatch-vm-<host> key from its ~/.ssh/authorized_keys,
and revoke the token with keylatch gateway token revoke vm-<host>.
```

| Flag | Default | Description |
|------|---------|-------------|
| `--choose` |  | choose the repositories again |

Examples:

```
keylatch setup vm me@devbox
keylatch setup vm me@devbox --choose
```

### `keylatch ui`

Start the local browser UI for keylatch.

```
keylatch ui [flags]
```

```text
Start a local HTTP server that serves the keylatch browser UI.

The server binds only to 127.0.0.1 by default. A one-time bootstrap URL is
opened in the browser through a short-lived private page, so it never appears
on a command line, and is shown when stdout is a terminal; opening
it exchanges the token for a session cookie and a session proof that only that
browser tab holds, then opens the main UI. A tab opened by hand has no proof:
run keylatch ui again to sign in. The default scope is read; any wider scope
needs a human to approve at a terminal.

Container reachability: --listen (or KEYLATCH_UI_LISTEN) selects a
non-loopback bind address, e.g. for Docker port-forwarding. The UI serves
plain HTTP, so a non-loopback bind also needs --insecure-listen; without it
the command exits with a usage error. It is still refused outright in LLM
sessions (see below). Requests must name the address in the Host header:
127.0.0.1, localhost, [::1] and the --listen host are accepted, anything
else is refused. Recommended container
usage: -e KEYLATCH_UI_LISTEN=0.0.0.0:7890 with --insecure-listen.

Security notes:
  - When CLAUDECODE=1 (or any LLM session signal) is set, the scope is
    locked to status-only and write endpoints are not mounted (return 404).
  - --unsafe-bind-all and --listen/KEYLATCH_UI_LISTEN are both ignored in
    LLM sessions — non-loopback binds are refused unconditionally.
  - --scope=token-minting must be explicitly requested for token minting.
  - The URL is never printed to a non-terminal stdout.
```

| Flag | Default | Description |
|------|---------|-------------|
| `--demo` |  | run in demo mode with sample data |
| `--insecure-listen` |  | allow a non-loopback bind; the UI serves plain HTTP, so the session cookie crosses the network in cleartext |
| `--listen` |  | explicit non-loopback bind address, e.g. 0.0.0.0:7890 (Docker; non-LLM sessions only; overrides KEYLATCH_UI_LISTEN) |
| `--no-open` |  | do not attempt to open browser automatically |
| `--port` | `7890` | port to listen on |
| `--scope` | `read` | session scope: read\|setup\|admin\|token-minting (anything above read needs a human at a terminal) |
| `--unsafe-bind-all` |  | bind to 0.0.0.0 (non-LLM sessions only) |

Examples:

```
keylatch ui
keylatch ui --listen 127.0.0.1:7890 --no-open
```
{/* cli-reference:end */}
