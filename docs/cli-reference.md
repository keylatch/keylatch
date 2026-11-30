# Keylatch CLI Reference

## Global flags

| Flag | Description |
|------|-------------|
| `--json` | Output in JSON format |
| `--quiet` | Suppress non-essential output |
| `--log-level` | Set log verbosity (`debug`, `info`, `warn`, `error`) |
| `--version` | Print version information and exit (equivalent to the `keylatch version` subcommand below) |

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
| `7` | BootstrapMissing | `keylatch bootstrap` has not been run |
| `8` | InsecureArgv | A sensitive value was passed via argv (shell history leak) |
| `9` | InternalError | Unexpected internal failure |
| `10` | NotImplemented | Reserved; no release command returns it |

---

## Runtime modes

The `--runtime` flag is used with `keylatch run`.

| Mode | LLM sessions | Description |
| `gateway` | Allowed | Default for API-key HTTP services. Credential injected via the local gateway with schema validation; SDK base URL and key variables as well when the template declares SDK routes. |
| `gateway` | Allowed | SDK-compatible credential exchange through the gateway. |
| `minted` | Allowed; the mint policy refuses agents | A scoped credential minted for the command and revoked on exit. |
| `placeholder` | Allowed | Placeholders that keylatchd swaps for the real value toward the connection's own hosts (git, `gh`, npm, pip, cargo, docker). Served by keylatchd. |
| `adapter` | Allowed | A protocol adapter or credential helper authenticates for the child (databases, git credential, ssh-agent). Served by keylatchd. |
| `contained` | Policy and approval | The real value in a Keylatch sandbox. Only with `--runtime contained`; never selected automatically. |

The `gateway`, `placeholder` and `adapter` modes are permitted in LLM sessions. Raw credential values are never returned to the agent process in any mode. No command prints a stored credential value.

---

## Commands

### `keylatch agent install` and `keylatch agent uninstall`

```sh
keylatch agent install claude-code --dry-run
keylatch agent install cursor --mcp --mcp-proxy remote-docs=https://mcp.example.com/mcp
keylatch agent install claude-code --sandbox
keylatch agent uninstall claude-code --sandbox
keylatch doctor --agents --json
keylatch doctor --agents --drift-results /path/to/results --json
keylatch doctor --agent-socket-probe --json
```

With no component flags, install writes the guard, MCP server and rules. `--guard`, `--mcp` and `--rules` select individual components. `--mcp-proxy` is repeatable and writes only a connection name and URL; tokens remain in Keylatch. URLs require HTTPS except for loopback development servers. Duplicate connection names and credential-bearing URLs are rejected before configuration is written. Existing entries remain unchanged unless `--upgrade` is supplied. `--project` selects project configuration; `--all` selects detected harnesses.

`--sandbox` is an explicit, separate component for Claude Code. It enables the sandbox, removes Keylatch exclusions, disables unsandboxed fallback, adds state read restrictions and allows daemon sockets. Linux must allow all Unix socket creation; macOS permits the named sockets. Inspect the `--dry-run` diff before applying host settings. Uninstall requires human presence and retains read restrictions and disabled fallback. `doctor --agents` reports `excluded` when a Keylatch exclusion remains and `unknown` when settings could not be read; this field is an exclusion check, not proof that the host sandbox is running.

### `keylatch mcp proxy`

```sh
keylatch mcp proxy remote-docs --url https://mcp.example.com/mcp
keylatch mcp proxy remote-docs --url https://mcp.example.com/mcp \
  --oauth refresh_token --oauth-client-id registered-client
```

The stdio proxy injects the connection's bound header credential without putting it in the agent configuration. `--namespace` selects the vault namespace. OAuth supports `refresh_token` and `client_credentials`; store the refresh token or client secret in the bound header field. `--oauth-token-url` overrides discovery and `--oauth-scope` selects the requested scope. Every OAuth endpoint must match the field's declared host bindings; redirects are refused. Rotated refresh tokens are saved before the new access token is used. Failed persistence refuses forwarding.

The standard MCP server also exposes `keylatch_explain` with `provider`, optional `account`, `command`, optional `cwd` and `runtime`. Prefer an argument array for `command` to preserve spaces within individual arguments. It evaluates the request as an agent without executing it or returning credential values.

### `keylatch setup`

Guided first-time setup wizard.

```
keylatch setup
```

Interactive wizard that selects a backend, initializes `~/.keylatch/`, stores a first credential, and optionally configures an agent profile. Use this on first install.

---

### `keylatch init`

Initialize a Keylatch configuration skeleton or scaffold an integration.

```
keylatch init ci [--write] [--config <path>] [--force]
keylatch init integration --agent <agent>
```

**Subcommands:**

#### `keylatch init ci`

Generate a `keylatch.yaml` skeleton and GitHub Actions workflow snippet.

| Flag | Description |
|------|-------------|
| `--write` | Write the GitHub Actions snippet to `.github/workflows/keylatch-ci.yml` |
| `--config` | Output path for `keylatch.yaml` (default: `./keylatch.yaml`) |
| `--force` | Overwrite existing files |

#### `keylatch init integration`

Scaffold a Keylatch integration for an AI agent in the current project.

```
keylatch init integration --agent <agent>
```

Detects the project language (Go: `go.mod`, Python: `pyproject.toml`/`requirements.txt`, Node: `package.json`) and writes:
- `scripts/keylatch-setup.sh` (shell), `scripts/keylatch_setup.py` (Python), or `scripts/keylatchSetup.ts` (Node)
- `.keylatch/integration.yml` with the detected agent and placeholder provider list

| Flag | Description |
|------|-------------|
| `--agent` | AI agent to integrate with (required). One of: `claude-code`, `gemini`, `cursor`, `generic` |

**Example:**

```bash
keylatch init integration --agent claude-code
# Writes: .keylatch/integration.yml, scripts/keylatch-setup.sh
# Prints next steps and a link to docs/integrations/agents/claude-code.md
```

After running, edit `.keylatch/integration.yml` to set your actual provider name, then run the generated setup script.

---

### `keylatch bootstrap`

Initialize local keylatch configuration (scriptable).

```
keylatch bootstrap --backend <op|bw> [--dry-run] [--json] [--kek keystore|passphrase]
```

Creates `~/.keylatch/` (mode `0700`), `config.json` (mode `0600`), and `audit.log` (mode `0600`). Idempotent — safe to run multiple times. For the `file` backend it stores the vault identity in the OS keyring. When none is usable it asks, in a terminal, for a passphrase that wraps the vault key instead, and without a terminal it fails. No flag and no environment variable keeps the key in a plaintext file; only `allow_insecure_file_kek` in the operator's own config file does. Re-running it moves a plaintext identity from an older install into the keyring.

| Flag | Description |
|------|-------------|
| `--dry-run` | Print plan without writing anything |
| `--json` | Output plan as JSON |
| `--backend` | Required. The manager to connect: `op` or `bw`. Others need `KEYLATCH_ALLOW_UNSUPPORTED_BACKEND` |
| `--kek` | How the vault key is held: `keystore` (an OS keyring, never a passphrase) or `passphrase` (Argon2id, asked on the terminal on every use). Default: the keystore, then a passphrase when no keyring is usable and a terminal is available |

---

### `keylatch scan`

Find credentials in text before it reaches a model or a transcript.

```
keylatch scan [--redact] [path...]
```

Reads the files, or standard input, and prints `file:line: kind` for every line that holds a credential in a
known format (`credential`) or a Keylatch canary (`canary`). It never prints the value. Exit `2` when it finds
anything, so a hook can stop a prompt or a tool result from leaving. With `--redact` the text is written to
standard output with each finding replaced and the exit status is `0`.

---

### `keylatch doctor`

Diagnose keylatch configuration and environment.

```
keylatch doctor [--json] [--verbose] [--redact-paths] [--category <cats>] [--quiet] [--sandbox]
```

`keylatch doctor --sandbox` instead reports what the host lets the contained runtime do: user, mount, PID,
network and cgroup namespaces, seccomp, Landlock and the cgroup leaf. It exits `2` when the contained runtime cannot run, `1`
when only an optional layer is missing and `0` otherwise. See [contained-runtime.md](contained-runtime.md).

**Exit codes:**
- `0` — all checks passed (warnings are informational only)
- `1` — warnings present but no blocking failures
- `2` — at least one check failed (blocking failure)

| Flag | Description |
|------|-------------|
| `--json` | Output as JSON v1 schema (`_schema`, `exit`, `checks`, `summary`) |
| `--verbose` | Show all checks, including passing ones |
| `--redact-paths` | Hash path values in output (for support bundles) |
| `--category` | Comma-separated list of categories to run (e.g. `environment,backends`) |
| `--quiet` | Suppress table output; only exit with the appropriate code |
| `--repair` | Attempt automated repair for checks that have a safe, idempotent fix. Currently supported: `acl.keychain_unlock` only (re-issues the keychain ACL via the same logic as `keylatch keychain-repair-acl`). Every other failing/warning check prints `[no automated repair] <name>: run: <fix hint>` instead — most failure classes (missing bootstrap, wrong backend selected, an external CLI not installed) have no safe automated fix. |
| `--yes` | Skip the interactive per-check confirmation prompt that `--repair` shows before repairing |

**JSON v1 schema (`--json`):**

```json
{
  "_schema": "v1",
  "exit": 0,
  "checks": [
    {"name": "bootstrap.keyring", "section": "environment", "ok": true, "detail": "...", "fix": ""}
  ],
  "summary": {"ok": 5, "warn": 1, "fail": 0},
  "agent_session": {"detected": true, "signals": ["CLAUDECODE", "ticket"], "harness": "claude-code"}
}
```

`agent_session.signals` names every agent signal that fired: harness environment variables, `ancestry:<harness>` when a harness executable is an ancestor process, and `ticket` for a valid `keylatch launch` session ticket. It never contains values.

**Bootstrap checks:**
- `bootstrap.keyring` — verifies `~/.keylatch/keyring/keyring.json` is present and non-empty
- `bootstrap.config` — verifies `~/.keylatch/config.json` is present and parseable

**KEK storage check:**
- `backend.kek` — fails with "plaintext KEK on disk" whenever a plaintext vault identity file is in use, whether or not `allow_insecure_file_kek` permits it, or remains beside a keyring item; warns when the identity comes from `KEYLATCH_AGE_IDENTITY`

**Integration check (I3):**
- `I3 integration-markers` — walks cwd for known agent marker files (`.claude/settings.json`, `.cursor/rules`, `AGENTS.md`, `CLAUDE.md`, `.gemini/config.yml`). If markers are found but `.keylatch/integration.yml` is absent, reports `[ok]` with an informational note and a link to the relevant integration guide (visible with `--verbose`/`--json`) — this is a suggestion, not a warning, since having an unrelated agent marker present says nothing about install health. Also passes with `[ok]` if `.keylatch/integration.yml` exists.

**Optional-feature checks (informational, not warnings):** `gateway.running` (gateway not started), `plaintext_retention` (runtime monitor / `keylatch ui` not started), and `connections.configured` (no connections added yet) report `[ok]` with an informational detail rather than `[warn]` when the corresponding optional feature simply hasn't been enabled — none of these force doctor's exit code away from `0`.

**`--repair` scope:** currently repairs `acl.keychain_unlock` only, by re-running `RepairACL`/`RepairItemACLs` (the same operations `keylatch keychain-repair-acl` performs). Every other failing/warning check is reported as `[no automated repair] <name>: run: <fix hint>` rather than repaired.

---

### `keylatch version`

Print version information and exit — identical output to the `--version`
global flag (see [Verify the installation](./installation.md#verify-the-installation)).

```
keylatch version [--json]
```

| Flag | Description |
|------|-------------|
| `--json` | Output `{"Version":..., "Commit":..., "BuildDate":...}` |

---

### `keylatch modes`

List available runtime modes.

```
keylatch modes [--json]
```

| Flag | Description |
|------|-------------|
| `--json` | Output as JSON with `modes` array; each entry includes `name`, `available`, `use_when`, `security_level`, `requires`, `reason`, and `fix` |

The `fix` column is populated for unavailable modes and is empty for available ones.

---

### `keylatch explain`

Explain whether a run is allowed and how its secret would be delivered, without running anything. Reads the policy and provider templates only; never prints a secret value.

```
keylatch explain [--json] run <connection> -- <command> [args...]
keylatch explain [--json] policy [connection]
keylatch explain schema
```

| Flag | Description |
|------|-------------|
| `--json` | Output the versioned JSON document (`schema_version`, `decision`, `runtime`, `child_location`, `approval`, `hosts`, `scope`, `rejected_runtimes`, `residual_risk`) |
| `--actor` | Evaluate as this actor instead of the inferred one |
| `--cwd` | (`run`) Evaluate for this working directory |
| `--runtime` | (`run`) Ask about one runtime: `gateway`, `placeholder`, `adapter` or `contained` |

See [Host guards and keylatch explain](integrations/host-guards.md) for the schema and a guard hook example.

---

### `keylatch connect`

Register a new credential connection.

```
keylatch connect                                     # on a terminal: search and pick a provider or app
keylatch connect <provider>                          # interactive prompt
keylatch connect <provider> -f api_key=@-            # read from stdin (CI-safe)
keylatch connect <provider> -f api_key=@prompt       # interactive secure prompt
keylatch connect <provider> --provider-ref api_key=<uri>  # resolve from external store
keylatch connect <app> [--ref <uri>] [--accept-unverified]  # catalog app
```

**Picker.** With no id, `connect` on a terminal asks for a search (a name, an id, or `category:<name>`), lists the ten best matches numbered and unverified apps marked, and connects the number you type. For a catalog app it also offers to use an existing vault item: the reference you type is passed as `--ref`. Without a terminal, with `--json`, or in an agent session, `connect` with no id fails and points to `keylatch search`.

**Catalog apps.** An id that is not a provider template but is in the app catalog is stored as a custom secret with the app's hosts and injection rule (see [custom-secrets.md](./custom-secrets.md#app-catalog)). The hosts and rule are printed to stderr, and on a terminal the page where the key is created. The key is read as `secret add --value-stdin` reads it, or `--ref <uri>` takes an `op://`, `aws-sm://` or `hashivault://` reference with the same checks as `secret add --ref`. An unverified entry has hosts and a rule that were not checked against the vendor's documentation: on a terminal `connect` asks `y/N` first; without one it needs `--accept-unverified`, which skips only that question and never the approval below. Approval is the same as for `secret add`: from a terminal with the approver passphrase the secret is live at once, otherwise (an agent session, piped stdin) it stays pending until `keylatch secret approve`. A provider template id always wins over a catalog id. `-f`, `--stdin-field`, `--from-env`, `--local-only`, `--provider-ref`, `--host`, `--slot`, `--env`, `--account`, `--class`, `--namespace` and `--json` do not apply to a catalog app and are refused; `--ref` and `--accept-unverified` are refused for a provider template. An unknown id lists the five closest matches.

**Examples**

```bash
keylatch connect openrouter
keylatch connect sentry -f auth_token=@-
keylatch connect github --provider-ref token=op://Keylatch/github/token
keylatch connect billing --provider custom --host api.billing.example:443 --slot header:Authorization:Bearer --env BILLING_API_KEY -f token=@- --test-url https://api.billing.example/v1/ping --expect 200
keylatch connect openrouter --provider-ref api_key=aws-sm://us-east-1/prod/openrouter#api_key
keylatch connect openrouter --provider-ref api_key=hashivault://secret/prod/openrouter#api_key
```

**`--provider-ref` URI schemes**

| Scheme | Provider | Required binary | Example |
|--------|----------|----------------|---------|
| `op://vault/item/field` | 1Password CLI | `op` v2+ | `op://Private/Anthropic/api_key` |
| `aws-sm://region/secret[#key]` | AWS Secrets Manager | `aws` CLI v2+ | `aws-sm://us-east-1/prod/openrouter#api_key` |
| `hashivault://mount/path[#field]` | HashiCorp Vault | `vault` CLI v1.17+ | `hashivault://secret/prod/openrouter#api_key` |
| `bw://<org-or-personal>/<collection>/<item>/<field>` | Bitwarden | `bw` CLI | `bw://personal/-/My%20Service/password` |

**Deferred resolution**: The URI is stored verbatim in the keylatch vault.
The external PM is called at runtime (on each `keylatch run` or gateway request) —
the plaintext is never written to disk. Credential rotation in the upstream PM is
automatically picked up on next use.

**Flags**

| Flag | Description |
|------|-------------|
| `--provider-ref <field>=<uri>` | Store a field as an external reference URI (repeatable). Validation is performed locally — the external PM is not contacted at connect time, except for `bw://`, where the item is looked up once and stored by ID. |
| `--field <field>=<value>` | Supply a field value directly (incompatible with `--provider-ref` for the same field). |

See [External Store References](./backends/external-references.md) for full documentation.

**Custom connections** (`--provider custom`) declare their own binding: `--host`, `--slot`, `--env`, `--placeholder-prefix`, `--placeholder-min-length`. Creating or widening one is human-only and needs presence. `--test-url <https-url>` with `--expect <status>` (default 200) then sends one request through the placeholder runtime carrying only a placeholder and fails unless the status matches, so a pass shows the stored value, the slots and the hosts agree. The URL must lie inside the declared hosts, and only a human can use the flag because the request carries the credential. `keylatch explain` reads the same binding for hosts and slots.

**Local-only fields**

A field the process only uses itself (a JWT, session or encryption secret) has no host to send it to. Mark it with `--local-only` and Keylatch stops storing a value for it.

```
keylatch connect <provider> --class dev --local-only JWT_SECRET=ephemeral
keylatch local-only set <provider> <field> <ephemeral|operation|contained|none>
```

| Mode | Behaviour |
|------|-----------|
| `ephemeral` | `keylatch run` generates a random value (48 random bytes, base64url) once per run and gives every child the same one. It is never stored, and the stored secret is never read for that field. |
| `operation` | Accepted and recorded; `keylatch run` refuses it with a "not available yet" error. |
| `contained` | Accepted and recorded; `keylatch run` refuses it with a "not available yet" error. |

| Flag | Description |
|------|-------------|
| `--class dev\|test\|prod` | Connection class. `ephemeral` needs `dev` or `test`; a `prod` or unclassified connection rejects it. |
| `--local-only <field>=<mode>` | Set a field's mode (repeatable). |

On a `dev` or `test` connection, fields named `*_SECRET`, `*_SIGNING_KEY`, `*_ENCRYPTION_KEY` or `SECRET_KEY_BASE` are suggested for `ephemeral`. The suggestion is applied only when a human confirms the prompt; agent callers and non-interactive runs get a hint. Changing a field toward weaker delivery (for example `ephemeral` to `contained`, or `none`) is human-only. `status` and `describe` show each field's mode.

---

### `keylatch search`

Find provider templates and catalog apps to connect: `keylatch search [query] [--category <name>] [--limit <n>] [--json]`. See [search](./cli/search.md).

---

### `keylatch catalog`

`keylatch catalog validate [file-or-dir...]` checks catalog entry files, or the entries built into the binary when none is given. See [custom-secrets.md](./custom-secrets.md#app-catalog).

---

### `keylatch secret`

Manage custom secrets: an API key (or an `op://`, `aws-sm://` or `hashivault://` reference)
for a service that has no provider template, with the hosts, paths and methods it may be
sent to and how it is injected.

```bash
keylatch secret add <name> (--value-stdin | --ref <uri>) [--replace] --host <host> [--host ...] \
  [--path <prefix> ...] [--method <M> ...] \
  (--header "<Name>: <format with {value}>" | --query <param> | --basic <user>) \
  [--base-url-env <ENV>]
keylatch secret list [--json]
keylatch secret show <name> [--json]
keylatch secret rm <name> [--force]
keylatch secret approve <name>
keylatch secret reject <name>
```

`add` takes effect at once only from a terminal with the approver passphrase; otherwise (and always in an LLM session) it only proposes the secret, pending until `approve`; `rm`, `approve` and `reject` are blocked there (exit 2); `approve` and `reject` need the approver passphrase. The value is never accepted as an
argument. `list` and `show` print metadata only. See [custom-secrets.md](./custom-secrets.md).

---

### `keylatch backup`

Back up keylatch's own configuration. A backup never holds a secret value.

```
keylatch backup [--output <file>] [--json]
```

Writes a tar archive of the allowlisted configuration files: `config.json`
(with credential references removed), `policy.json`, `policy.d/`, `grants.json`,
`custom-secrets.json`, `actors.json`, your provider templates and
`gateway/config.json`. See [backup.md](./backup.md) for the full list and for
what is never included: key material, `backend login` credentials, sealed
sessions, the audit log and anything the vault returns.

- Blocked in LLM sessions (exit `2`): the archive maps references, hosts and
  allowlists.
- Needs no presence and no passphrase. The archive is written with mode 0600,
  carries a SHA-256 manifest, and never replaces an existing file.
- Refuses, and writes nothing, when a secret scan of the content finds a
  credential in a known format or a keylatch canary.

**Archive structure:**

```
manifest.json      — format version, keylatch version, time, size and SHA-256 per file
config.json        — and the other allowlisted files, under their names
policy.d/<connection>.json
```

**Flags**

| Flag | Description |
|------|-------------|
| `--output <file>` | Output file path (default: `keylatch-config-<timestamp>.tar` in cwd) |
| `--json` | Print the file list and counts as JSON |

**Example**

```bash
keylatch backup --output keylatch-config.tar
```

---

### `keylatch restore`

Restore keylatch's configuration from a backup.

```
keylatch restore [--dry-run] [--json] <archive>
```

Checks every file before writing anything: the format version, the allowlist,
path traversal, the SHA-256 manifest, and each file's content (policy documents
are parsed the way `keylatch policy import` parses them). On any error nothing
is written. Policy documents and provider templates are replaced as a set;
`config.json` keeps the target machine's own credential references.

- Blocked in LLM sessions (exit `2`).
- Needs human presence: it replaces policy, grants and gateway settings. The
  prompt lists every changed file.
- `--dry-run` prints the changes against the current configuration and writes
  nothing; it needs no presence.
- Refused when the keylatch broker is installed, because the broker's policy
  lives in the daemon.
- Refuses an old backup of secret values (from earlier versions of `keylatch
  backup`) and points to the vault's own export and to
  [restore-drill.md](./guides/restore-drill.md).

On a new machine, run `keylatch backend login` and `keylatch gateway init`
afterwards: credentials and the gateway signing key are not in a backup.

**Flags**

| Flag | Description |
|------|-------------|
| `--dry-run` | Show the changes and write nothing |
| `--json` | Print the changes as JSON |

**Example**

```bash
keylatch restore --dry-run keylatch-config.tar
keylatch restore keylatch-config.tar
```

---

### `keylatch keys`

Show and change how the vault key is protected.

```
keylatch keys status [--json]
keylatch keys rewrap --to keystore|passphrase
```

`status` reports where the key-encryption key is held (`os-keyring`,
`passphrase`, `plaintext-file` or `external`) and `plaintext_kek`, which is true
while a plaintext identity file is on disk. Nothing is changed and no key
material is shown.

`rewrap` generates a fresh key (a new identity in the OS keyring, or a passphrase
typed twice on the terminal) and re-wraps the vault's data keys under it. Before
anything is deleted it proves that the new key alone opens the keyring and
recovers the same keys, then reads every secret through it; only then is the
plaintext identity overwritten with random bytes and removed. If the proof fails
the keyring is wrapped back under the previous key. It needs a human at a
terminal. A copy of the old plaintext identity opens nothing afterwards.

---

### `keylatch test`

Test a connection against the provider's validation endpoint.

```
keylatch test <connection> [--namespace <ns>]
```

---

### `keylatch status`

Show connection health for all configured providers.

```
keylatch status [--namespace <ns>] [--test] [--json]
```

| Flag | Description |
|------|-------------|
| `--test` | Run live validation tests before reporting |
| `--namespace` | Restrict to a specific namespace (default: `default`) |

---

### `keylatch describe`

Describe a connection or provider template. No secret values are returned.

```
keylatch describe <connection-or-provider> [--json]
```

---

### `keylatch list`

List stored credential connections.

```
keylatch list [--json] [--namespace <ns>]
```

Field values are never included in list output.

---

### `keylatch validate`

Validate connections against their provider schemas.

```
keylatch validate [--namespace <ns>] [--strict]
```

---

### `keylatch call`

Dispatch a single named HTTP action from a provider's action catalog.

Full reference and action catalog: [docs/call.md](call.md)

```
keylatch call <connection> <action> [--param key=value]... [--list] [--json] [--include-headers]
```

| Flag | Default | Description |
|------|---------|-------------|
| `--param key=value` | | Action parameter (key=value). Repeat for multiple params. |
| `--runtime <mode>` | | Override runtime mode for this call. |
| `--list` | `false` | List available actions for the connection and exit. |
| `--json` | `false` | Output as JSON Lines (`{"status_code":200,"duration_ms":42,"body":{...}}`). |
| `--include-headers` | `false` | Append a trailing headers JSON line (Authorization stripped). |
| `--namespace` | `default` | Vault namespace. |
| `--account` | | Account name for multi-account providers. |

**Examples**

```bash
# List available actions for openai.
keylatch call openai --list

# Call the list-models action.
keylatch call openai list-models

# Call with a query param and JSON output.
keylatch call openai list-files --param purpose=fine-tune --json

# All headline providers.
keylatch call anthropic list-models
keylatch call openrouter list-models
```

**Exit codes**

| Code | Meaning |
|------|---------|
| `0` | Success (2xx) |
| `1` | Non-2xx response or argument error |
| `3` | Credential not found in vault |
| `5` | Dispatch failed (network error) |

---

### `keylatch run`

Run a subprocess with injected credentials.

```
keylatch run <connection> [--runtime <mode>] [--dry-run] [--json] [--clean-env] [--extra <var>] -- <command> [args...]
```

| Flag | Default | Description |
|------|---------|-------------|
| `--runtime` | the template's mode | Runtime mode: `gateway`, `placeholder`, `adapter`, `minted` or `contained` (see `keylatch modes`). `placeholder`, `adapter` and `contained` are served through a running keylatchd. `adapter` runs the command against a protocol adapter (see [protocol adapters](protocol-adapters.md)). |
| `--dry-run` | `false` | Show what would be injected and executed without running the command. Exits 0 if the plan is executable, non-zero otherwise (SecretNotFound=6, BootstrapMissing=7, RuntimeNotAvailable=5). |
| `--json` | `false` | Output dry-run plan as JSON (requires `--dry-run`) |
| `--clean-env` | `false` | Minimal child environment (PATH, HOME, USER, SHELL, TERM, LANG, and injected vars) |
| `--extra <var>` | | Preserve a specific variable when using `--clean-env`. Repeatable. |
| `--allow <prefix>` | | Allow an extra command prefix for this run only (blocked in LLM sessions). Repeatable. |
| `--target <host:port>` | | `adapter` runtime: the database; must match the connection's adapter hosts. |
| `--db-user <role>` | `postgres` | `adapter` runtime: the database role the adapter logs in as. |
| `--database <name>` | `postgres` | `adapter` runtime: the database used when the client names none. |

**`--dry-run` behaviour**

When `--dry-run` is set, keylatch:
1. Resolves the connection (finds which backend/provider template to use).
2. Resolves the runtime mode (which driver would be selected).
3. Runs pre-flight checks (LLM guard, policy) but does **not** decrypt credentials or exec the child process.
4. Prints the execution plan. Sensitive values (credentials, gateway tokens) are **never** shown — only redacted placeholders.

**`--dry-run --json` output schema (v1)**

```json
{
  "_schema": "v1",
  "plan": {
    "_schema": "v1",
    "runtime": "gateway",
    "provider": "openrouter",
    "connection": "openrouter",
    "env_added": [
      "KEYLATCH_GATEWAY_URL=<resolved: http://127.0.0.1:7878>",
      "KEYLATCH_GATEWAY_TOKEN=<would-be-issued scope:openrouter.*, ttl:1h>",
      "KEYLATCH_RUNTIME=gateway"
    ],
    "env_stripped": ["KEYLATCH_GATEWAY_TOKEN"],
    "argv": ["node", "script.js"],
    "policy": {
      "llm_session": false,
      "approval_required": false
    }
  }
}
```

Fields:
- `runtime` — chosen mode name (e.g. `"gateway"`)
- `provider` — provider/connection identifier
- `connection` — connection identifier (same as provider in current MVP)
- `env_added` — list of env var assignments that would be made (values are redacted placeholders for sensitive vars; gateway token shown as `<would-be-issued scope:..., ttl:...>`)
- `env_stripped` — list of `KEYLATCH_*` vars from the parent environment that would be stripped before child exec
- `argv` — the full argv that would be exec'd
- `policy.llm_session` — whether the current session is detected as an LLM session
- `policy.approval_required` — whether an approval JWT was supplied

**Examples**

```bash
keylatch run openrouter -- node script.js
keylatch run openrouter --dry-run -- node script.js
keylatch run openrouter --dry-run --json -- node script.js
keylatch run openrouter --runtime gateway -- python main.py
keylatch run aws --runtime minted -- aws s3 ls
keylatch run openrouter --clean-env -- node script.js
keylatch run openrouter --clean-env --extra DATABASE_URL -- node script.js
```

---

## Runtime errors

When keylatch encounters a structured runtime error (e.g. gateway not running, secret not found, token mint failure), it prints to stderr in the canonical format:

```
error[<Class>]: <provider> + <mode>: <reason>. <fix-hint>
```

Examples:

```
error[RuntimeNotAvailable]: anthropic + gateway: gateway is not running. Try: keylatch gateway up
error[SecretNotFound]: openrouter + gateway: no credential found for this connection. Try: keylatch connect openrouter --field api_key=@prompt
error[RuntimeNotAvailable]: openrouter + gateway: failed to mint session token. Run: keylatch doctor --category runtime
```

**Exit codes for runtime errors**

| Class | Exit code | Meaning |
|-------|-----------|---------|
| `RuntimeNotAvailable` | 5 | Mode unavailable (gateway down, mode removed) |
| `GatewayNotRunning` | 5 | Gateway process not running |
| `SecretNotFound` | 6 | No credential stored for this connection |
| `BootstrapMissing` | 7 | `keylatch bootstrap` has not been run |
| `PolicyDeny` | 3 | Policy explicitly denied the request |
| `SecurityBlock` | 2 | Blocked by LLM session guard |
| `ApprovalRequired` | 4 | Human approval required |
| `InternalError` | 9 | Unexpected internal failure |
| `NotImplemented` | 10 | Command exists but its implementation is a stub |

---

### `keylatch set`

Write a credential value.

```
keylatch set <service> <key>    # prompts for value
```

---

### `keylatch versions`

List versions of a stored credential.

```
keylatch versions <path> [--json]
```

---

### `keylatch rollback`

Roll back a credential to a previous version.

```
keylatch rollback <path> <version>
```

---

### `keylatch destroy-version`

Delete a specific version of a credential.

```
keylatch destroy-version <path> <version>
```

---

### `keylatch check-expiry`

Warn about credentials expiring within the configured window.

```
keylatch check-expiry [--days <n>] [--json]
```

---

### `keylatch config`

Manage keylatch configuration.

```
keylatch config list
keylatch config get <key>
keylatch config set <key> <value>
```

**Examples**

```bash
keylatch config list
keylatch config get backend
keylatch config set backend op
keylatch config set backend bw
```

Credential keys are rejected — use `keylatch set` for credentials.

---

### `keylatch approve`

Approve a pending secret-access request by token. **Blocked in LLM sessions**, requires an interactive terminal and asks for the approver passphrase; the decision is signed with the approver key.

```
keylatch approve <token> [--reason <text>] [--json]
```

#### `keylatch approve init`

Set or change the approver passphrase. Terminal only; changing it asks for the current passphrase.

```
keylatch approve init
```

| Flag | Description |
|------|-------------|
| `--reason <text>` | Record a reason for the approval |
| `--json` | Output result as JSON |

#### `keylatch approve list`

List all pending approval requests.

```
keylatch approve list [--json]
```

Columns: `ID | PROVIDER | AGENT | REQUESTED-AT | TTL-REMAINING | STATUS`

Entries past their TTL show `STATUS=expired` and can no longer be acted upon.

---

### `keylatch launch`

Start an agent harness from your own terminal with a session ticket.

```
keylatch launch [--harness <name>] -- <command> [args...]
```

The harness and every process it starts carry `KEYLATCH_SESSION_TICKET`, a signed ticket bound to the launcher process and valid for 12 hours, so Keylatch treats them as an agent session even when their environment is cleared. `--harness` is one of `claude-code`, `codex`, `cursor`, `gemini-cli`, `opencode`, `aider`, `copilot-cli`; without it the harness is inferred from the command name. The launcher refuses to run inside an agent session or without an interactive terminal, and exits with the harness's exit code.

---

### `keylatch key`

Sign, verify, encrypt or decrypt with a key that never leaves the daemon.

```
keylatch key sign <connection> [--field <name>] [--alg <alg>] [--in <file|->] [--out <file>] [--encoding raw|hex|base64]
keylatch key verify <connection> --sig <file> [--field <name>] [--alg <alg>] [--in <file|->]
keylatch key encrypt <connection> [--field <name>] [--aad <text>] [--in <file|->]
keylatch key decrypt <connection> [--field <name>] [--aad <text>] [--in <file|->]
keylatch key jwt-sign <connection> [--field <name>] [--alg HS256|ES256|EdDSA] [--kid <id>] [--in <claims.json|->]
```

The command goes to `keylatchd serve` over the control socket; without a daemon it fails, because the key is read only inside the daemon. Algorithms are named as in JOSE: `HS256`, `HS384`, `HS512`, `EdDSA` (`Ed25519`), `ES256`, `ES384`, `PS256` (RSA-PSS, SHA-256), `RS256` (RSA PKCS#1 v1.5, SHA-256) and `A256GCM` (`AES-256-GCM`). `sign` and `verify` use ASN.1 DER for ECDSA; `jwt-sign` uses the fixed-width form JWS requires and reads a JSON object from `--in` or stdin. Ciphertext is `nonce || ciphertext || tag`. Input is limited to 256 KiB.

`--field` and `--alg` may be omitted when the connection has one field and the operation has one allowed algorithm. A request outside the connection's allowlist exits 2; an unknown connection exits 3; a `verify` that does not match exits 1.

The allowlist is managed through the daemon:

```
keylatch key allow <connection> --field <name> [--secret <backend path>] [--op <ops>] [--alg <algs>] [--agent-decrypt] [--ssh-agent] [--host-key <SHA256:...>]
keylatch key revoke <connection> [--field <name>] [--op <ops>] [--alg <algs>] [--agent-decrypt] [--ssh-agent]
keylatch key list [<connection>]
keylatch key agent --protocol ssh|gpg --socket <path>
```

`--secret` is the backend path of the key: a PEM private key (PKCS#8, PKCS#1, SEC1 or OpenSSH) for asymmetric algorithms, the raw bytes for HMAC, and 32 bytes (raw, hex or base64) for AES-256-GCM. `--op` takes `sign`, `verify`, `encrypt`, `decrypt`, `jwt-sign` and `gpg_sign`, comma separated. Decrypt returns plaintext, so agent and host callers are refused unless the field was allowed with `--agent-decrypt`.

`allow` adds or widens an entry. The daemon authenticates the exact effective before/after policy through its trusted OS prompt while holding the policy lock. Caller-supplied digests never authorize edits. Agent and service callers are refused before prompting. The system broker can authenticate a host caller through that user's OS prompt, using the socket peer's UID, PID and process start time. Its keys and sealed allowlist are private to that user's partition. The standalone daemon also requires terminal confirmation and refuses host callers. On Linux, use the system broker: unprivileged standalone polkit cannot display request details and fails closed. Missing or refused platform authentication leaves policy unchanged (exit 2). The daemon derives the audit digest from the authenticated summary. `revoke` narrows or removes an entry and is open to any caller; with no `--op`, `--alg` or flags it removes the field, or every field of the connection when `--field` is omitted. `list` shows the entries; agent and host callers do not see the backend path. Every change is audited as `key.policy_change` with a before and after summary before it is published.

The allowlist is stored as `key-operations.json` in the Keylatch state directory, sealed with an HMAC keyed from the installation's audit salt. The daemon refuses a file whose seal does not match, so an edit made outside Keylatch grants nothing: key operations fail with an integrity error, and `keylatch doctor` reports `daemon.key_operations` as failing until the file is restored, or deleted and its entries re-added with `keylatch key allow`.

Keys are read from the backend for one request and parsed per request; nothing is cached. Go cannot zero the parsed key structures of RSA and ECDSA keys or the AES key schedule, so those can remain in daemon memory until the garbage collector reuses them (the byte buffers Keylatch holds are cleared). Go's `runtime/secret` would erase such temporaries, but it requires `GOEXPERIMENT=runtimesecret` and is not part of a default build, so Keylatch does not use it.

`keylatchd serve` also answers the ssh-agent protocol on `ssh-agent.sock` beside the control socket (`--ssh-agent-socket`, `KEYLATCH_SSH_AGENT_SOCKET`; `off` disables it) for fields allowed with `--ssh-agent`. It lists and signs only. With `--host-key`, a key signs only SSH authentication for the exact session ID, public key and allowed server verified by `session-bind@openssh.com`; OpenSSH 8.9 and later sends it. Forwarding, rebinding and arbitrary signing are refused for these restricted keys. Git commit signing uses an unrestricted SSH signing key. Allow an Ed25519, ECDSA or RSA key with `--ssh-agent`, then:

```
export SSH_AUTH_SOCK=<ssh-agent.sock>
git config gpg.format ssh
git config user.signingkey /path/to/signing.pub     # the public key
git config gpg.ssh.allowedSignersFile /path/to/allowed_signers
git commit -S -m "message"
```

The standalone daemon also provides an Assuan GnuPG signing endpoint at `gpg-agent.sock` beside its control socket. Set `--gpg-agent-socket <path>` to select another path, or `off` to disable it. A field must explicitly allow `gpg_sign`; ordinary `sign` permission does not expose it. Supported combinations are RSA PKCS#1 with SHA-256 (`RS256`), P-256 with SHA-256 (`ES256`), P-384 with SHA-384 (`ES384`), and Ed25519 (`EdDSA`) with SHA-256, SHA-384 or SHA-512. GnuPG hashes the OpenPGP message before requesting a signature. Private-key import, export, generation and decryption commands are refused.

Use a dedicated GnuPG home containing the matching OpenPGP public key. Obtain its agent socket with `gpgconf --homedir <home> --list-dirs agent-socket`. If the socket resides outside that home, first run `gpgconf --homedir <home> --create-socketdir`; platforms that keep sockets inside the home need no separate socket directory. With the system broker, run `keylatch key agent --protocol gpg --socket <agent-socket>` in a terminal. With a standalone daemon, either use that relay or pass the socket path to `keylatchd serve --gpg-agent-socket`. Run GnuPG with `--homedir <home> --no-autostart`; RSA signing also needs `--digest-algo SHA256`. Keylatch does not replace an existing GnuPG agent. Public keygrips must match the private key stored in Keylatch.

On Unix, `keylatch key agent --protocol ssh --socket <path>` similarly exposes the broker's SSH signing endpoint; set `SSH_AUTH_SOCK` to that path. The relay accepts only its own OS user and forwards requests through the authenticated control connection. The broker chooses the user's private partition from the connected process identity and rechecks the peer and policy before key discovery or signing. The relay receives public keys and signatures only. Ctrl-C closes active connections and removes the local socket. Local protocol sockets are not yet available on Windows.

Every signing request is audited as `key.operation` with the operation, algorithm, connection, field, caller kind and the SHA-256 of the input, never the key or the data; an operation that cannot be audited is not returned.

---

### `keylatch deny`

Deny a pending secret-access request by token. **Blocked in LLM sessions**, requires an interactive terminal and asks for the approver passphrase.

```
keylatch deny <token> [--reason <text>] [--json]
keylatch deny --all [--yes] [--json]
```

| Flag | Description |
|------|-------------|
| `--reason <text>` | Record a reason for the denial |
| `--all` | Deny all pending approvals |
| `--yes` | Skip the `--all` confirmation prompt |
| `--json` | Output result as JSON (`{deniedCount, requestIds}` for `--all`) |

See [approval.md](approval.md) for full approval system documentation including TTL, auto-deny, and policy modes.

---

### `keylatch audit`

View the local audit log (value-free).

```
keylatch audit [--summary] [--since <time>] [--json]
keylatch audit export [--since <RFC3339>] [--until <RFC3339>] [--format jsonl] [--output <file>]
keylatch audit head [--json]
keylatch audit verify [--anchor <file>] [--json]
```

`audit export` writes the events in a time range as JSON Lines, each with its log file, sequence number and chain hash. It verifies the chain of every log file that can hold events in the range first and writes nothing if one fails. Blocked in LLM sessions.

`audit head --json` prints `{"seq", "hash", "time", "key_id"}` for the last entry. Keep it somewhere the log's writer cannot reach, then run `audit verify --anchor <file>` later: the chain must verify and the anchor's entry must be in the log, so a log cut back after the anchor was taken fails. The gateway also writes the head hash to the OS log (journald with `SYSLOG_IDENTIFIER=keylatch-audit`, `os_log` on macOS, the Windows Event Log) at start and every 1000 events.

---

### `keylatch ui`

Start the local browser UI.

```
keylatch ui [--port <n>] [--scope <scope>] [--demo] [--no-open] [--unsafe-bind-all] [--listen <addr>] [--insecure-listen]
```

| Flag | Default | Description |
|------|---------|-------------|
| `--port` | `7890` | Port to listen on |
| `--scope` | `read` | Session scope: `read` (also `status-only`), `setup`, `admin`, `token-minting`. Anything above `read` needs a human at a terminal |
| `--demo` | | Run with stub data |
| `--no-open` | | Do not open the browser; only allowed when stdout is a terminal, where the URL is shown |
| `--unsafe-bind-all` | | Bind to `0.0.0.0` (non-LLM sessions only); needs `--insecure-listen` |
| `--listen` | | Explicit bind address such as `0.0.0.0:7890` (non-LLM sessions only); needs `--insecure-listen` unless it is loopback |
| `--insecure-listen` | | Accept a non-loopback bind. The UI serves plain HTTP, so the session cookie crosses the network in cleartext |

A non-loopback bind without `--insecure-listen` exits with exit code 1. Every
request must carry a `Host` that names the server (`127.0.0.1`, `localhost`,
`[::1]` or the `--listen` host, on the listen port); anything else gets `421`.
A write whose `Origin` is not the same origin as its `Host` gets `403`.
`/metrics` needs the session.

The one-time bootstrap URL is shown only when stdout is a terminal; otherwise it
goes only to the OS browser opener. In an LLM session, scope is forced to
`read` and `--unsafe-bind-all` is ignored.

---

### `keylatch gateway`

Manage the local typed provider gateway.

```
keylatch gateway <subcommand>
```

#### `gateway init`

```
keylatch gateway init [--docker]
```

Generates the gateway signing key, stores it wrapped by the KEK at `~/.keylatch/gateway/signing.key.enc`, and writes `gateway-config.json`. A raw `signing.key` file from an older install is wrapped and deleted the first time the gateway starts. With `--docker`, also writes a Docker Compose file.

#### `gateway up`

```
keylatch gateway up [--port <n>] [--detach] [--unsafe-bind-all]
```

Starts the local process gateway. Binds to `127.0.0.1:<port>` by default.
The gateway reads credentials from the AEAD-encrypted vault at the canonical
path `<namespace>/<category>/<provider>/<field>` (e.g. `default/ai/openrouter/api_key`).

If a policy file exists at the default policy path (see `keylatch policy`,
below) when the gateway starts, every request is evaluated against it
(actor/connection/capability/runtime, sourced only from the verified
session token and the matched route). No policy file present is
pass-through allow, not default-deny — see the `default_deny` note in the
`keylatch policy` section for how to make a policy fail-secure. The policy
is loaded once at startup; editing the file requires a `gateway down` /
`gateway up` restart to take effect.

| Flag | Default | Description |
|------|---------|-------------|
| `--port` | `7878` | Port to listen on |
| `--detach` | | Background mode (stub in current release) |
| `--unsafe-bind-all` | | Bind to `0.0.0.0` (non-LLM sessions only) |
| `--no-audit` | | Start without an audit log. A human approves it at a terminal, it runs in the foreground only (not with `--detach`), and credential reads are not recorded |
| `--allow-source <CIDR>` | | Repeatable. Refuse callers whose TCP peer address is outside every CIDR (IPv4 or IPv6), before authentication and for every path including `/health`. `X-Forwarded-For` and similar headers are never read. Malformed CIDRs fail startup. |
| `--github-mint <connection>` | | Serve `POST /mint/github` for this `github-app` connection, using its `mint.github_app` policy from the operator config (see `keylatch mint`). |

The gateway refuses to start without a writable audit log unless `--no-audit` is given.

**`POST /mint/github`** returns a GitHub App installation token for exactly one
repository: `{"repository":"owner/name","permissions":{"contents":"write"}}`
(permissions optional; default `contents=write`, `pull_requests=write`,
`metadata=read`). It needs `Authorization: Bearer <session token>` where the
token carries the `github.mint` capability. The `administration` permission is
refused regardless of policy; the connection's `mint.github_app` policy
(allowed repositories, permission ceiling, `max_ttl`) still applies; without a
`permission_ceiling` the ceiling is the default permissions above, and a request
above it is `403 mint_denied` (edit it with `keylatch gateway config
set-mint-policy`). An
audit log is required. The reply is `{"token","expires_at","repository","permissions"}`
with `Cache-Control: no-store`. A token with `pull_requests=write` can merge a
pull request, so branch protection on the repository remains the merge gate.

#### `gateway token renew`

```
keylatch gateway token renew --file FILE [--gateway ADDR] [--overlap DURATION] [--if-expiring-within DURATION]
```

```bash
# once: a 1h token its holder may keep renewing for 30 days
keylatch gateway token create devbox-mint --allow github.mint --ttl 1h --renewable-for 720h --out ~/.config/devbox/mint-token
# from a timer, every 20 minutes
keylatch gateway token renew --file ~/.config/devbox/mint-token
```

Reads the token in `FILE` (one line, mode `0600`, not a symlink), sends it to the gateway's
`POST /token/renew` (`--gateway` is `host:port` or `http://host:port`; default the configured
`listen`, else `127.0.0.1:7878`; never through `HTTP(S)_PROXY`), and replaces `FILE`
atomically with the successor. Before asking the gateway it creates the temporary file next
to `FILE`, so a successor is never issued that cannot be stored; on any failure `FILE` is
left as it was. `--if-expiring-within 30m` renews only when the token expires within 30
minutes, so a frequent timer does not renew every run.

**What renewal can and cannot do** (the security model):

- Only a token created with `--renewable-for` renews, and only until that deadline
  (`renew_until`, a signed claim, at most 8760h after `create`). After it, create a new token.
- The successor has exactly the predecessor's signed claims: actor, capabilities, caller
  kind, LLM-session flag and parent. The request carries nothing that could change them (an
  unknown body field is refused), so renewal never gains a capability. Its lifetime equals the
  predecessor's and is cut at `renew_until`, so renewal never extends past the deadline.
- A revoked, expired or tampered token cannot renew. Each token renews **once**: a second
  renewal of the same token answers `409 already_renewed`, so a stolen copy of a token that its
  holder already renewed cannot fork the chain, and whichever party renews first locks the
  other out, which shows up as a failed timer.
- The predecessor keeps working for `--overlap` (default 5m, at most 15m; `0` revokes it at
  once), so a copy still in use elsewhere (a guest) can be replaced.
- `gateway token revoke` ends the whole chain: revoking any token also revokes what was renewed
  from it and a predecessor still in its overlap. `revoke ACTOR` counts the chain as one token.
- Tokens with `--max-uses` are not renewable (renewal would reset the count). Neither are
  command-bound, nonce-bound or approval tokens.
- `POST /token/renew` sits behind `allow_source` like every route, needs no capability (the
  caller proves it holds the token) and is audited as `token_issue` with `via: renew`.
- A token saved with `--save` is not updated in the backend by renewal; renewal is for tokens
  kept in files.

Errors: `401 token_invalid` (bad, expired or revoked), `403 not_renewable`,
`403 renew_window_closed`, `409 already_renewed`, `400 invalid_request`.

#### `gateway apply`

```
keylatch gateway apply -f FILE [--dry-run] [--no-restart]
```

Makes the gateway's settings (listen, allowed sources, `github_mint`, each listed connection's
mint policy and proxy listeners) match a versioned desired-state file exactly, prints the
difference, and restarts `keylatch-gateway.service` when it is running and something changed. A
second run with the same file changes nothing. `-f -` reads stdin. Schema and ownership rules:
[gateway desired state](gateway-apply.md).

```bash
keylatch gateway config export > gateway.json
keylatch gateway apply -f gateway.json --dry-run
keylatch gateway apply -f gateway.json
```

#### `gateway config export`

```
keylatch gateway config export
```

Prints the current gateway settings as an apply file (`schema_version` 1); applying it changes
nothing.

#### `gateway down`

```
keylatch gateway down
```

Sends SIGTERM to the running gateway process.

#### `gateway status`

```
keylatch gateway status
```

Reports running state and active token count. No credential values.

#### `gateway token create`

```
keylatch gateway token create ACTOR [--allow CAPABILITY]... [--ttl DURATION] [--max-uses N] [--quiet | --out FILE] [--save]
```

Mints a gateway token (`KEYLATCH_GATEWAY_TOKEN`) for `ACTOR`. The gateway keeps only a record
of it (id, accessor, actor, capabilities, expiry), never the token itself.

```bash
# print the token, its id, accessor and expiry
keylatch gateway token create claude-code --allow openrouter.chat --ttl 1h
# only the token, on one line, for a pipe or $(...)
keylatch gateway token create ci --allow github.mint --ttl 30m --quiet
# write it to a file nobody else can read; stdout shows only the id, accessor and expiry
keylatch gateway token create devbox-mint --allow github.mint --out ~/.config/devbox/mint-token
# also keep it in the configured backend (1Password, keychain, ...)
keylatch gateway token create devbox --allow github.mint --save
```

Where the token goes:

- default: printed as `token: ...` with `id:`, `accessor:` and `expires:` lines;
- `--quiet` (the global flag): only the token and a newline;
- `--out FILE`: the token alone, written atomically (a temporary file in the same directory,
  then a rename) with mode `0600`. A missing parent directory is created with mode `0700`; a
  symlink or anything but a regular file at `FILE` is refused. The token is not printed;
- `--save`: also stored in the configured backend at `default/gateway/ACTOR/token`, replacing
  that actor's previously saved token (the previous token stays valid until it expires or is
  revoked). `ACTOR` must then use letters, digits, `.`, `_` and `-`. Refused in an LLM session.

With `--out` or `--save` the token is not printed, and `--quiet` prints nothing. If writing the
file or saving fails, the new token is revoked at once, so no half-delivered token stays valid.

`--save` is opt-in rather than the default: a backend such as 1Password may need an interactive
unlock, which an unattended `create` cannot answer, and a host that reads tokens from files
(`--out`) gains nothing from a second copy.

**Token security properties:**

- **TTL** (`--ttl`): from 1s to 1h. A longer value is refused (earlier versions silently
  shortened it to 1h). Expired tokens return `401 token_expired`.
- **Scope** (`--allow`): Each token is scoped to one or more capabilities (`<provider>.<action>`). Requests outside scope return `403 capability_mismatch`. Any capability needs your approval.
- **Audience isolation**: The capability format `<provider>.<action>` prevents cross-provider use.
- **Replay protection** (`--max-uses`): Tokens with `--max-uses N` are accepted at most N times. Replay returns `401 token_exhausted`.
- **Revocation**: `gateway token revoke` ends a token. Revoked tokens return `401 token_revoked`.

| Flag | Default | Description |
|------|---------|-------------|
| `--allow` | | Capability to allow (e.g. `openrouter.chat`, `github.mint`). Repeatable. |
| `--ttl` | `10m` | Token lifetime, 1s to 1h (e.g. `10m`, `1h`) |
| `--max-uses` | `0` (unlimited) | Maximum uses. LLM sessions cannot create unlimited tokens. |
| `--out` | | Write the token alone to this file (atomic, `0600`) |
| `--save` | `false` | Also store the token in the backend at `default/gateway/ACTOR/token` |
| `--renewable-for` | | Let the holder renew the token with `gateway token renew` until this long from now (at most `8760h`) |

#### `gateway token list`

```
keylatch gateway token list [--json]
```

Lists active tokens without token values. `ACCESSOR` shows the first 8 characters of the
accessor followed by `...`; `revoke` accepts it as printed.

#### `gateway token revoke`

```
keylatch gateway token revoke ID|ACCESSOR|ACTOR [--all | --keep-newest]
```

```bash
keylatch gateway token revoke devbox-mint                 # the actor's only active token
keylatch gateway token revoke devbox-mint --keep-newest   # all but its most recent token
keylatch gateway token revoke 3f9c2a1b...                 # by the accessor prefix `list` prints
```

Revokes a token and the tokens derived from it. The argument is a token id, a full accessor,
an accessor prefix of at least 8 characters (with or without the `...` that `list` prints), or
an actor name; an id or accessor wins over an actor of the same spelling. When several active
tokens match, they are listed on stderr and nothing is revoked unless `--all` (revoke every
match) or `--keep-newest` (keep the most recently issued) is given.

A token stored with `create --save` also loses its backend entry, unless a newer saved token of
the same actor holds it. A failure to delete the entry is reported but does not undo the
revocation.

#### `gateway logs`

```
keylatch gateway logs [--follow]
```

---

### `keylatch runtime`

Subcommands for runtime mode management.

#### `runtime doctor`

```
keylatch runtime doctor [--json]
```

Diagnose runtime mode configuration and gateway connectivity.

---

### `keylatch registry`

Inspect and validate the provider template registry.

#### `registry validate`

```
keylatch registry validate <path>
```

Validates a provider template YAML against the JSON Schema. Exits `0` on success, `1` on failure.

#### `registry list`

```
keylatch registry list [--json]
```

Lists all registered providers.

---

### `keylatch agent`

Agent profile setup commands.

```
keylatch agent setup <name> --mode <mcp|env> [--dry-run] [--namespace <ns>]
```

Supported agent names: `claude-code`, `codex`, `cursor`, `openhands`.

---

### `keylatch mcp`

Start the Keylatch MCP server.

```
keylatch mcp --stdio
```

Exposes 5 tools: connection status, capability check, policy evaluation, run-under-keylatch, and receipt retrieval. Never exposes secret values.

`keylatch_run` checks the command against the provider's `allowed_command_prefixes`: the executable must match by exact name (`python3evil` does not match `python3`), and an entry such as `node script.js` or `tsx scripts/` also constrains the first arguments. A permitted command runs as an agent caller through the gateway runtimes with a scoped session token and a scrubbed environment, and writes one `run` audit event. Connection policy decides first, as it does for `keylatch run`: with no policy that allows agents the tool is refused. The tool refuses when the gateway signing key or the audit log is unavailable. The socket transport (`--port`) is not offered on Windows; use stdio.

---

### `keylatch policy`

Manage runtime access policies. The model, the connection policy document
format and every example are in [`docs/policy.md`](policy.md).

```
keylatch policy init [--force]
keylatch policy import <dir>
keylatch policy export <dir> [--force]
keylatch policy check <connection> --as agent|host|service|human [--runtime <r>] [--action <a>] [--json]
keylatch policy check <actor> <connection> [-- <cmd...>] [--capability <cap>] [--json]
keylatch policy allow <connection> --as agent|host|service|human [--runtime placeholder[,adapter]] [--ttl <duration>]
keylatch policy allow <actor> <connection> [--capability <cap>] [--command <cmd>] [--ttl <duration>]
keylatch policy deny <connection> --as agent|host|service|human
keylatch policy list [--json]
keylatch policy remove <rule-id>
```

**Policy denies by default.** `run`, `call` and every gateway request are
denied with ``no policy for <connection>: run `keylatch policy init` `` until a
policy allows them. A rules file (`policy.json`) that omits `default_deny`
denies whatever no rule allows; only an explicit `"default_deny": false`
allows. A connection policy document names the caller kinds that may use a
connection; a kind it does not name is denied.

`allow <connection> --as <kind>` sets the connection's document to allow that
caller kind, creating the document if there is none. `--runtime` adds runtimes
(gateway, placeholder, adapter, minted, contained) to the ones the kind already
has, which are its defaults when the entry names none; `--ttl` sets the session
cap. Whatever the flags do not set (executables, units, approval, request cap)
stays as it is, and the command prints what it kept. It is how a host caller, a
process outside any agent scope that the default policy denies, gets access:
`keylatch policy allow npm --as host --runtime placeholder`. With the system broker
installed the change is made to the broker's signed policy, against the policy
it was read from (a change accepted in between makes the command stop and ask
you to run it again), and the presence prompt lists what it widens; `deny` does
the same. `allow <actor> <connection>` appends a rule to the rules file instead,
and `allow host prod` (an actor named like a caller kind) is refused with a
pointer to `--as`.

`init` (with `--force` over an existing policy), `import`, `allow`, `deny` and
`remove` need a human at a terminal (see [`docs/policy.md`](policy.md)); `check`
and `export` are read-only and need none. `check` answers with the same function
`run`, `call` and the gateway use.

Two other constraints specific to a **gateway-loaded** policy
(`gateway up`'s `PolicyPath`, see below):

- `"mode": "permissive"` is rejected at gateway startup — the gateway can
  always receive LLM-session requests, which permissive mode forbids.
- Rules with a `commands` or `cwds` constraint are rejected at gateway
  startup — the gateway has no shell command or working directory to match
  against, so such a rule (typically copied from a rule meant for CLI
  enforcement) can never match gateway traffic.

---

### `keylatch grant`

Issue, list and revoke capability grants. A grant overrides a policy denial
only when it was issued with a presence proof, so `create` and `revoke` need a
human at a terminal.

```
keylatch grant create <connection> --actor <actor> [--capability <cap>] [--ttl <duration>] [--command <cmd>] [--cwd <dir>] [--max-uses <n>]
keylatch grant list [--json]
keylatch grant revoke <id>
```

---

### `keylatch broker`

Inspect and manage the in-process token broker cache. Subcommands operate on
metadata only — no credential values are emitted.

**Requires the broker to be running in-process.** If the broker is owned by a
separate gateway process, use `keylatch gateway status` instead. Out-of-process
calls return exit code 2 with an actionable error message.

#### `broker status`

```
keylatch broker status [--json]
```

List all active scoped tokens managed by the in-process broker.

| Flag | Description |
|------|-------------|
| `--json` | Output as JSON (`{grants:[...], total:N}`) |

**Table columns:** `PROVIDER | ACTOR-HMAC | SCOPED-TOKEN-ID | EXPIRES-AT | INSERTED-AT`

No credential values (raw tokens, JWTs, API keys) are ever included in the output.
Actor IDs are HMAC-hashed; the raw actor string never appears.

**Empty state:** Prints `No active scoped tokens.` and exits 0.

**Out-of-process:** Exits 2 (`SecurityBlock`) with an actionable error.

**Example:**

```bash
keylatch broker status
keylatch broker status --json
```

#### `broker dry-run`

```
keylatch broker dry-run <provider> <command> [--json]
```

Report what a broker token exchange for a provider and command would request
**without issuing a token**. Does not call the provider token endpoint and does
not mutate the cache. Emits a `broker.dry_run_requested` audit event.

The report is a preview of the request, not a policy check:

- `scopes_requested` is one scope, `<provider>.<first word of the command>`
  (path and `.exe`/`.sh` suffix removed, lowercased), or `<provider>.*` for a
  blank command.
- `scoped_token_ttl` is a fixed `1h0m0s`; it is not read from the provider
  template.
- `policy_decision` is always `not_evaluated` with the reason `policy not
  evaluated`. The command does not consult your policy engine, so the report
  never says `allow`, and `not_evaluated` does not mean `keylatch run` or
  `keylatch call` would be allowed or denied.

| Argument | Description |
|----------|-------------|
| `<provider>` | Provider slug (e.g. `openrouter`, `github`) |
| `<command>` | Command string the actor would run (used to derive scopes) |

| Flag | Description |
|------|-------------|
| `--json` | Output as JSON |

**Table columns:** `FIELD | VALUE` (provider, command, scopes\_requested, scoped\_token\_ttl, policy\_decision, reason)

**Error exits:**
- Exit 1 (`UserError`) — provider has no broker configuration
- Exit 2 (`SecurityBlock`) — broker not running in-process

**Examples:**

```bash
keylatch broker dry-run openrouter "node script.js"
keylatch broker dry-run github "gh pr list" --json
```

#### `broker revoke`

```
keylatch broker revoke <id> [--json]
keylatch broker revoke --all [--yes] [--json] [--actor <id>]
```

Revoke an active scoped token by ID, or revoke all active tokens.

The `<id>` argument is the `SCOPED-TOKEN-ID` shown by `broker status`.

**Single token revoke:**
- Marks the token revoked and evicts it from the cache.
- Attempts provider-side revocation if the provider template declares a
  revocation endpoint (best-effort; logged on failure).
- Emits a `broker.token_revoked` audit event.

| Argument | Description |
|----------|-------------|
| `<id>` | Scoped-Token-ID from `broker status` |

| Flag | Description |
|------|-------------|
| `--json` | Output as JSON (`{token_id, status}`) |

**Error exits:**
- Exit 1 (`UserError`) — token not found or already revoked
- Exit 2 (`SecurityBlock`) — broker not running in-process

**Revoke all (`--all`):**

```
keylatch broker revoke --all [--yes] [--json] [--actor <id>]
```

Lists all active grants and prompts `Revoke all N? [y/N]`.

| Flag | Description |
|------|-------------|
| `--all` | Revoke all active tokens |
| `--yes` | Skip confirmation prompt |
| `--actor` | Filter to tokens for this actor ID only |
| `--json` | Output as JSON (`{revokedCount, tokenIds}`) |

Race tolerance: tokens that expire between listing and revoking are skipped silently.

**Examples:**

```bash
keylatch broker revoke tok_abc123
keylatch broker revoke tok_abc123 --json
keylatch broker revoke --all
keylatch broker revoke --all --yes
keylatch broker revoke --all --yes --json
keylatch broker revoke --all --actor alice --yes
```

---

### `keylatch keychain-init`

Initialize or verify the dedicated Keylatch keychain (`~/.keylatch/keylatch.keychain-db`).

```
keylatch keychain-init [service] [--verify-acl] [--force]
```

Safe to re-run (e.g. during `keylatch setup`): if a working unlock credential
already exists, `keychain-init` reuses it and only repairs the ACL — it never
generates a new one unless neither the keychain-db nor the login-keychain
unlock item exists yet. Re-running it never orphans secrets stored under the
current credential.

`--force` regenerates the unlock credential unconditionally, even if this would
orphan secrets stored under the current one. Only use it after confirming you
accept that data loss (e.g. the login-keychain unlock item was lost or
corrupted and the existing keychain-db is unrecoverable anyway).

### `keylatch keychain-repair-acl`

Re-issue the keychain ACL for the current binary path (after moving or re-signing the binary).

```
keylatch keychain-repair-acl
```

### `keylatch keychain-list`

List all `keylatch-*` items in the custom keychain (names only, no values).

```
keylatch keychain-list
```

### `keylatch keychain-clear`

Remove all keys for one service from the keychain.

```
keylatch keychain-clear <service>
```

---

### `keylatch completion`

Generate shell completion scripts.

```
keylatch completion <shell>
```

Supported: `zsh`, `bash`, `fish`, `pwsh`.

---

## See also

- [Getting Started](getting-started.md)
- [Provider Templates](provider-templates.md)
- [Security](security.md)
- [SECURITY.md](../SECURITY.md)
