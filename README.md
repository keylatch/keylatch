# Keylatch

Your secrets stay in the vault you already use, such as 1Password or Bitwarden, and keylatch routes your agents through its local gateway to vault references, so agents and the processes they run get short-lived session tokens, never your keys. [What keylatch keeps](docs/what-keylatch-keeps.md) lists what keylatch itself stores.

- **Keys stay in your vault.** Agents hold a session token and a gateway URL; the gateway reads the real key when a request needs it and sends it only to the provider.
- **Policy and audit.** A default-deny policy decides who may use which connection, and a tamper-evident audit log records every use without the value.
- **Works with your agents.** A guard hook for Claude Code and registered sessions for Codex, Cursor, Gemini CLI, OpenCode, Aider and Copilot CLI.

Before you rely on it, read [When is it safe?](#when-is-it-safe): in-user mode is not a security boundary.

## Demo

The [quickstart](docs/quickstart.md) takes you from nothing to an agent holding a session token; `keylatch ui --demo` starts the browser UI in demo mode.

## Get started

Three paths reach the same result: the gateway holds the vault connection and the agent gets a session token. [Which setup do I need?](#which-setup-do-i-need) helps you choose. What the gateway, policy and audit do is described in the [docs home](docs/index.md#what-keylatch-does).

### Container + CLI

For servers, VMs and many agents. The gateway runs in a container next to your vault; the CLI inside it sets it up. Create the Docker secrets first; the full recipe, including 1Password, is [Run the gateway in Docker](docs/guides/docker.md).

```bash
export KEYLATCH_VERSION=0.1.0
curl -fsSLO "https://raw.githubusercontent.com/keylatch/keylatch/v${KEYLATCH_VERSION}/examples/docker/compose.yaml"
docker compose run --rm keylatch setup --non-interactive --vault bitwarden
docker compose run --rm keylatch gateway up
docker compose up -d
docker compose exec -it keylatch /keylatch connection add openrouter
docker compose restart keylatch
docker compose exec -it keylatch /keylatch gateway token create my-agent --allow openrouter.chat.completion --ttl 1h
```

Give the printed token to your agent as `KEYLATCH_GATEWAY_TOKEN`. It never sees the provider key.

### CLI only

For one machine and a terminal.

```bash
brew install keylatch/tap/keylatch
keylatch setup --non-interactive --vault 1password
keylatch connection add openrouter
keylatch gateway up --detach
keylatch run openrouter --clean-env -- my-agent
```

`my-agent` runs with a session token and the gateway URL, not the provider key. Use `--vault bitwarden` for Bitwarden. Scoop, binary downloads and building from source are in [Installation](docs/installation.md); `keylatch setup` without flags is the guided version of the same steps, and `keylatch doctor` checks the result.

### App

For a UI. Install the CLI as in the CLI-only path, then open the browser UI against the same gateway:

```bash
keylatch ui --scope token-minting
```

The first-run wizard chooses a vault, connects a provider and starts the gateway. On the **Tokens** page, issue a token and copy the agent settings (`KEYLATCH_GATEWAY_URL` and `KEYLATCH_GATEWAY_TOKEN`) into your agent's shell. Anything above the default read scope needs a human at a terminal. [Desktop app](docs/desktop-app.md) describes the desktop shell around the same UI.

## Which setup do I need?

Pick Container + CLI for servers, VMs or many agents, CLI only for one machine and a terminal, and App if you want a UI. [Which setup do I need?](docs/which-setup.md) covers the choice of vault and the Advanced pages for VMs, CI, the broker and systemd services.

## When is it safe?

> **In-user mode is not a security boundary.** Without the broker, Keylatch runs as the same user as your agent. Detection, the guard hook and the policy file raise the cost of leaking a key; a determined agent running as you can still read what you can read. With the system broker, the keys move out of your account on Linux, macOS and Windows: the guided `keylatch setup` offers it (default yes) and never elevates without you answering, and `keylatch broker adopt` moves the secrets you already have (see [the Linux guide](docs/guides/broker-linux.md) and [the macOS and Windows guide](docs/guides/broker-macos-windows.md)). See [SECURITY.md](SECURITY.md) and [docs/security.md](docs/security.md) for what is and is not protected.

With the broker, the keys, the store, the policy and the audit log belong to the broker's own service account (`keylatch` on Linux, `_keylatch` on macOS, `NT SERVICE\keylatch` on Windows). A process running as you cannot read them, forge gateway tokens or rewrite the audit chain, and in gateway, placeholder and adapter modes the real value never enters a process that runs as you. In minted mode the child holds a short-lived, scoped credential. A `contained` child holds placeholders only, and a process running as you can still use that run's connection toward its bound hosts while it lasts, though it cannot read the credential. Root or an administrator, a compromised broker and kernel bugs are outside the model. Presence against a same-user agent is a boundary only through the OS prompt (polkit, Authorization Services, Windows Hello or the secure-desktop password); the Linux terminal fallback is friction. [What stays open on each platform](docs/security/threat-model.md#residual-risk-by-platform).

### The guard for Claude Code

```bash
keylatch setup agent claude-code
```

This wires a `PreToolUse` hook into Claude Code that blocks credential-access patterns before they run. See [docs/integrations/agents/claude-code.md](docs/integrations/agents/claude-code.md). The guard supports Claude Code only; other agents are detected but have no guard.

Never add `keylatch` to Claude Code's `sandbox.excludedCommands`: an excluded `keylatch run` starts the command after `--`, and everything it executes, outside the sandbox. `keylatch doctor` fails when it finds such an entry and prints the settings change to make. See [Never exclude keylatch from the sandbox](docs/integrations/agents/claude-code.md#never-exclude-keylatch-from-the-sandbox).

### Detection limits

Keylatch recognises these agent harnesses:

| Harness | Detected by |
|---------|-------------|
| [Claude Code](docs/integrations/agents/claude-code.md) | `CLAUDECODE`, `CLAUDE_CODE_ENTRYPOINT` |
| Codex CLI | `CODEX_SANDBOX`, `CODEX_SANDBOX_NETWORK_DISABLED` |
| Cursor | `CURSOR_AGENT`, `CURSOR_TRACE_ID` |
| Gemini CLI | `GEMINI_CLI` |
| OpenCode | `OPENCODE` |
| Aider | none (no hook API); start it with `keylatch run --agent aider` |
| GitHub Copilot CLI | none; set `CREDENTIALS_LLM_SESSION=copilot` in your shell rc |

Any tool that sets `CREDENTIALS_LLM_SESSION` to a non-empty value is treated as an agent session. Run `keylatch doctor --env` for the full list of variables.

> **Detection is a convenience, not a security boundary.** These variables live in the agent's own environment: an agent can unset them, and editor terminals can carry them for a human, in which case Keylatch errs toward restricting. Human-only commands (`policy approvals --approve` and `--deny`) additionally need an interactive terminal on stdin. A boundary that holds against a same-user agent needs a broker running outside the agent's account plus proof of human presence; the broker provides that (see [the Linux guide](docs/guides/broker-linux.md) and [the macOS and Windows guide](docs/guides/broker-macos-windows.md)).

When a session is detected, no command prints a raw credential value, `keylatch run` is allowed for the available modes, `keylatch ui` is limited to read-only status, and `keylatch gateway token create` rejects unlimited tokens.

### What Keylatch can and cannot guarantee

- Secret values are never echoed to stdout or stderr.
- The audit log records every read, write and injection without values.
- Detection blocks casual extraction; it does not stop a same-user agent that tries to evade it.
- Releases are cosign-signed with SLSA provenance, except v0.9.7; see [SECURITY.md](SECURITY.md).
- Keylatch sends no telemetry ([docs/telemetry.md](docs/telemetry.md)).

| Deployment | Agent runs in its harness sandbox | Agent has an unrestricted shell as the same user |
|---|---|---|
| Same-user install | Partial for gateway and typed-call use: values injected through the gateway or a typed call stay out of the child's environment and output. Keylatch installs no `denyRead` and the Claude Code sandbox reads everywhere by default, so the agent can read Keylatch state unless the harness denies it; `keylatch run --action` and `keylatch run` read the vault in-process, so denying it breaks them. Requires that Keylatch is not excluded from the sandbox. Remaining risk: misuse of granted capabilities. | Not a boundary: same-user files, the unlocked OS keystore and `ptrace` are reachable. Keylatch makes this a deliberate, detectable attack (detection, canaries, audit). |

See [docs/security/threat-model.md](docs/security/threat-model.md) for the full threat model. For vulnerability disclosure, SBOMs and artifact verification see [SECURITY.md](SECURITY.md).

### Keychain and file limits

The `keychain` backend keeps secrets in this computer's OS keychain (macOS Keychain, Secret Service, Windows Credential Manager), with no sync or recovery. The `file` backend is Keylatch's own encrypted store, not a password manager, and is not recommended. Both are preview. A vault identity kept in the OS keyring can be read by other processes running as your user while the keyring is unlocked. See [docs/backends/file.md](docs/backends/file.md).

## Advanced

Each page says which credential reaches the process.

### Run modes

`keylatch run` controls how credentials reach a child process. Run `keylatch help modes` for what is available now; [docs/runtime-modes.md](docs/runtime-modes.md) describes each mode.

| Mode | Flag | Description |
|------|------|-------------|
| `gateway` | `--runtime gateway` | Default for API-key HTTP services. The child gets a session token and a gateway URL, plus the SDK base URL and key variables when the provider template declares SDK routes; the gateway holds the real key. |
| `placeholder` | `--runtime placeholder` | For tools with no base-URL setting (git over https, `gh`, npm, pip, cargo, docker). The child gets worthless placeholders and `HTTPS_PROXY`; keylatchd swaps in the real value only toward the connection's own hosts. Picked when the template has host-bound slots. |
| `adapter` | `--runtime adapter` | For non-HTTP protocols and credential helpers (Postgres, MySQL, Redis, git credential, ssh-agent, docker credential). The child gets a local endpoint or helper; keylatchd authenticates upstream. |
| `minted` | `--runtime minted` | Not served on its own. Minted credentials (GitHub App, Google Cloud, Azure, OAuth refresh) reach the command through placeholder sessions: keylatchd mints the token and the command holds a placeholder. |
| `contained` | `--runtime contained` | Last resort, only on request and under policy and approval: a sandbox Keylatch builds, with no way out but the daemon's egress proxy, started as the calling user under the broker; the child holds placeholders and the real value appears only on the wire toward the connection's own hosts. |

Preview what a run would inject, without running it:

```bash
keylatch run openrouter --dry-run -- node script.js
```

The template picks the mode and `--runtime` overrides it. For git and `gh` on a machine that reaches a remote gateway, `keylatch gateway up --proxy-listen` is the network form of the placeholder runtime ([docs/proxy.md](docs/proxy.md)).

### Local gateway

Agent processes receive a short-lived session token and a gateway URL, not the provider key.

```bash
keylatch gateway up                       # generate the signing key
keylatch gateway up --detach              # listen on 127.0.0.1:7878
keylatch gateway token create claude-code --allow openrouter.chat.completion --ttl 1h
keylatch gateway status
keylatch gateway down
```

### Broker, CI, service and machine credentials, key operations

| Feature | Credential that reaches the process | Page |
|---------|-------------------------------------|------|
| Broker (Linux, macOS, Windows) | Capabilities only; keys stay under the broker's OS user | [The Linux broker](docs/guides/broker-linux.md), [macOS and Windows](docs/guides/broker-macos-windows.md) |
| CI | None held by the job: its CI identity token is verified, and the job is limited to the connections its trust entry lists | [CI workload identity](docs/guides/ci-workload-identity.md), [CI integration](docs/integrations/ci.md) |
| Service credentials | The unit's connection, released to the enrolled systemd unit only | [Service credentials for systemd units](docs/guides/service-credentials-systemd.md) |
| Machine credentials | None: the guest calls through the broker over mutual TLS | [Machine credentials for remote guests](docs/guides/machine-credentials.md) |
| Key operations | None: `keylatch config keys` rotates keylatch's own keys | [The Linux broker](docs/guides/broker-linux.md#rotate), [Backup](docs/backup.md) |
| MCP proxy | A bound bearer or OAuth token injected for a remote MCP server | [Remote MCP servers](docs/runtime-modes.md#remote-mcp-servers) |

More in [docs/advanced.md](docs/advanced.md).

### Backends in CI

```bash
export OP_SERVICE_ACCOUNT_TOKEN="ops_..."
keylatch setup --non-interactive --vault 1password
```

Keylatch refuses a backend credential exported in the environment unless
`backends.<id>.allow_env_credentials` is `true`, so a CI job that exports one sets
that in its config. On a workstation, store the credential with
`keylatch setup vault <id>` instead; it is kept wrapped by the KEK.

Keylatch never needs `BW_SESSION` in your shell, and it removes it (with other
backend credentials) from the environment of every command it runs.

| Variable | Purpose |
|----------|---------|
| `KEYLATCH_OP_VAULT` | 1Password vault name (default `Keylatch`) |
| `KEYLATCH_OP_BIN` | Path to the `op` binary |
| `KEYLATCH_BW_SERVER` | Vaultwarden server URL (`https://` only) |
| `KEYLATCH_BW_BIN` | Path to the `bw` binary |

More in [docs/backends/index.md](docs/backends/index.md) and [docs/integrations/ci.md](docs/integrations/ci.md).

### External store references (`--provider-ref`)

Resolve a field from an external store instead of typing it:

| URI scheme | Store |
|------------|-------|
| `op://vault/item/field` | 1Password |
| `bw://<org-or-personal>/<collection>/<item>/<field>` | Bitwarden |
| `aws-sm://region/secret[#key]` | AWS Secrets Manager |
| `hashivault://mount/path[#field]` | HashiCorp Vault |

```bash
keylatch connection add openrouter --provider-ref api_key=op://Keylatch/openrouter/api_key
```

### Child environment hygiene

`keylatch run` strips `KEYLATCH_*` configuration variables from the child. `--clean-env` reduces it further to `PATH`, `HOME`, `USER`, `SHELL`, `TERM`, `LANG` and the injected variables; `--extra NAME` keeps one more.

## Reference

### Supported vaults

`keylatch setup vault` prints every backend with its support tier.

| Backend | Tier | Notes |
|---------|------|-------|
| `bw` | supported | Bitwarden CLI, including Vaultwarden servers |
| `op` | supported | 1Password CLI |
| `vault` | supported | HashiCorp Vault KV v1/v2, token or AppRole; live suite against a Vault dev server |
| `aws-sm` | supported | AWS Secrets Manager; live suite against an emulator |
| `sops` | supported | SOPS files encrypted to age, read-only; decrypted in memory by the daemon |
| `gcp-sm` | community | Google Cloud Secret Manager; no emulator; no live suite has passed yet |
| `azure-kv` | community | Azure Key Vault; no live suite has passed yet |
| `doppler` | community | Doppler; cloud only; no live suite has passed yet |
| `infisical` | community | Infisical; no live suite has passed yet |
| `op-connect` | community | 1Password Connect server; no live suite has passed yet |
| `bws` | community | Bitwarden Secrets Manager, read-only; cloud only; no live suite has passed yet |
| `keychain` | preview | This computer's OS keychain (macOS Keychain, Secret Service, Windows Credential Manager); no sync or recovery |
| `file` | preview | Not recommended: Keylatch holds the secrets in its own encrypted files |

Set the backend with `keylatch config set backend op`; there is no default. The supported backends (`op`, `bw`, `vault`, `aws-sm`, `sops`) and the preview ones (`keychain`, `file`) open without `KEYLATCH_ALLOW_UNSUPPORTED_BACKEND=<name>`; [docs/backends.md](docs/backends.md) says what supported requires and why each other backend is not. `KEYLATCH_BACKEND` is read only when `backend` is unset in `config.json`: the config value wins. The configuration directory is `~/.config/keylatch` on Linux and `~/.keylatch` on macOS and Windows; `keylatch doctor --paths` prints the locations, and [docs/configuration.md](docs/configuration.md) lists every key.

### CLI

The full reference is [docs/cli-reference.md](docs/cli-reference.md). The common commands:

```bash
keylatch setup                                  # guided first-time setup; also writes shell completion
keylatch setup --non-interactive --vault 1password          # scriptable initialisation
keylatch setup agent claude-code                # install the guard hook
keylatch setup vault                            # vaults and their support tiers
keylatch connection add openrouter              # store a credential
keylatch connection add openrouter --provider-ref api_key=op://vault/item/field
keylatch connection list                        # list connections
keylatch connection test openrouter             # test one connection
keylatch run openrouter -- node script.js       # run with credentials injected
keylatch run openrouter --clean-env -- node script.js
keylatch run openai --action list-models        # one provider action
keylatch doctor --json                          # diagnose configuration and environment
keylatch audit tail                             # view the audit log
keylatch audit verify                           # check the audit hash chain
keylatch config backup                          # back up settings and policy (no secret values)
keylatch config restore keylatch-config.tar     # put a backup back
keylatch ui --no-open                           # print the browser UI URL (127.0.0.1:7890)
```

### Exit codes

| Code | Name | Meaning |
|------|------|---------|
| `0` | OK | Success |
| `1` | UserError | Invalid input or configuration |
| `2` | SecurityBlock | Blocked by the LLM-session guard |
| `3` | Missing | Resource not found |
| `4` | BackendUnavailable | Credential backend unreachable |
| `5` | OperationFailed | Internal or unrecoverable error |

### Documentation

- [Installation](docs/installation.md), [Quickstart](docs/quickstart.md), [Which setup do I need?](docs/which-setup.md), [CLI reference](docs/cli-reference.md)
- [Configuration](docs/configuration.md), [Environment variables](docs/cli/environment.md)
- [Operating modes](docs/operating-modes.md), [Runtime modes](docs/runtime-modes.md), [Proxy](docs/proxy.md), [Run an action](docs/call.md)
- [Security](docs/security.md), [Threat model](docs/security/threat-model.md), [Verifying releases](docs/verifying-releases.md)
- [Secure agent setup guide](docs/guides/secure-agent-setup.md), [The Linux broker](docs/guides/broker-linux.md), [The macOS and Windows broker](docs/guides/broker-macos-windows.md), [CI workload identity](docs/guides/ci-workload-identity.md), [Service credentials for systemd units](docs/guides/service-credentials-systemd.md), [Machine credentials for remote guests](docs/guides/machine-credentials.md), [Give a VM agent GitHub access](docs/guides/vm-github-access.md)
- [Integration guides](docs/integrations/index.md) and [per-agent guides](docs/integrations/agents/)
- [Desktop app](docs/desktop-app.md), [Desktop parity](docs/desktop-parity.md), [Telemetry](docs/telemetry.md), [Experimental features](docs/experimental.md)
- Configuration examples are in [examples/](examples/).

### Development

```bash
# Prerequisites: Go 1.26+, Bun 1.3+ (for web)
make build
make test
make lint
make check
```

Features that are not finished compile only with the `experimental` build tag; see [docs/experimental.md](docs/experimental.md).

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md).

## License

Apache-2.0, see [LICENSE](LICENSE).
