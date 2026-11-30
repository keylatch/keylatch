# Keylatch

**Keylatch keeps API keys out of model context and out of casual agent reach.** It stores credentials in an encrypted backend (1Password or Bitwarden) and injects them into subprocesses at run time. On Linux with systemd, the broker daemon keeps the keys under a separate OS user: agents get capabilities, never keys.

> **In-user mode is not a security boundary.** Without the broker, Keylatch runs as the same user as your agent. Detection, the guard hook and the policy file raise the cost of leaking a key; a determined agent running as you can still read what you can read. On Linux, `sudo keylatch broker install` and `keylatch broker adopt` move the keys out of your account (see [the broker guide](docs/guides/broker-linux.md)). See [SECURITY.md](SECURITY.md) and [docs/security.md](docs/security.md) for what is and is not protected.

```
Encrypted store (1Password / Bitwarden / Vault / AWS Secrets Manager / SOPS)
  -> Keylatch core (policy + audit)
    -> keylatch run injects scoped values into a subprocess
      -> (gateway modes) local gateway -> provider API
```

## Using Keylatch with Claude Code?

```bash
keylatch install-guard claude-code
```

This wires a `PreToolUse` hook into Claude Code that blocks credential-access patterns before they run. See [docs/integrations/agents/claude-code.md](docs/integrations/agents/claude-code.md). The guard supports Claude Code only; other agents are detected but have no guard.

Never add `keylatch` to Claude Code's `sandbox.excludedCommands`: an excluded `keylatch run` starts the command after `--`, and everything it executes, outside the sandbox. `keylatch doctor` fails when it finds such an entry and prints the settings change to make. See [Never exclude keylatch from the sandbox](docs/integrations/agents/claude-code.md#never-exclude-keylatch-from-the-sandbox).

## Install

Keylatch ships as a **CLI** (macOS, Windows, Linux), a **Docker image** and a **desktop app**. `keylatch ui` opens the same GUI in your browser.

### Desktop app

Final releases that include the desktop app attach a notarized universal `.dmg` for macOS, a signed `-setup.exe` for Windows, and an `.AppImage`, `.deb` and `.rpm` for Linux. Each one is cosign-signed, listed in `keylatch-desktop-<version>_checksums.txt` and covered by the release's SLSA provenance. See [Desktop app](docs/desktop-app.md#install) for install steps and [Verifying releases](docs/verifying-releases.md#step-5-verify-a-desktop-installer) for the checks. The desktop app does not update itself.

### Homebrew (macOS / Linux)

```bash
brew install keylatch/tap/keylatch
```

### Scoop (Windows)

```powershell
scoop bucket add keylatch https://github.com/keylatch/scoop
scoop install keylatch
```

### Binary download

Download `keylatch_<version>_<os>_<arch>.tar.gz` (`.zip` on Windows) from the [releases page](https://github.com/keylatch/keylatch/releases) and verify it against `keylatch-<version>_checksums.txt`:

```bash
sha256sum --check --ignore-missing keylatch-<version>_checksums.txt
```

Verify the checksums file with cosign (keyless signing through GitHub Actions OIDC):

```bash
cosign verify-blob \
  --certificate-identity-regexp '^https://github\.com/keylatch/keylatch/\.github/workflows/(release\.yml@refs/tags/v[0-9]+\.[0-9]+\.[0-9]+(-(alpha|beta|rc)\.[0-9]+)?|attest-release\.yml@refs/heads/main)$' \
  --certificate-oidc-issuer 'https://token.actions.githubusercontent.com' \
  --certificate keylatch-<version>_checksums.txt.pem \
  --signature keylatch-<version>_checksums.txt.sig \
  keylatch-<version>_checksums.txt
```

v0.9.7 shipped without signatures, SBOMs or provenance; see the [advisory](docs/security/advisory-v0.9.7-unsigned-release.md) and [Verifying releases](docs/verifying-releases.md). The CLI is not OS code-signed: install through Homebrew or Scoop, or for a raw macOS download run `xattr -dr com.apple.quarantine ./keylatch`.

### Docker

```bash
docker pull ghcr.io/keylatch/keylatch:latest
docker run --rm ghcr.io/keylatch/keylatch:latest --help
```

### Build from source

```bash
go install github.com/keylatch/keylatch/cmd/keylatch@latest
```

A `go install` build has no embedded browser UI (`keylatch ui` serves a placeholder page) and takes its version from the Go build information. Release builds embed the UI and the tag version.

## Quickstart

```bash
keylatch setup                              # backend, default-deny policy, doctor report
keylatch connect openrouter                 # store a credential
keylatch run openrouter --dry-run -- node script.js   # preview what would be injected
keylatch run openrouter -- node script.js   # run with credentials injected
keylatch doctor                             # verify the setup
```

A step-by-step walk-through lives in [docs/guides/secure-agent-setup.md](docs/guides/secure-agent-setup.md); configuration examples are in [examples/](examples/).

## Core concepts

### Backends

`keylatch backend list` prints every backend with its support tier.

| Backend | Tier | Notes |
|---------|------|-------|
| `bw` | supported | Bitwarden CLI, including Vaultwarden servers |
| `op` | supported | 1Password CLI |
| `file` | unavailable | Keylatch own encrypted store, not a password manager: a test fixture and an opt-in for existing installs; recovery, integrity and migration are unproven |
| `vault` | supported | HashiCorp Vault KV v1/v2, token or AppRole; live suite against a Vault dev server |
| `aws-sm` | supported | AWS Secrets Manager; live suite against an emulator |
| `sops` | supported | SOPS files encrypted to age, read-only; decrypted in memory by the daemon |
| `gcp-sm` | community | Google Cloud Secret Manager; no emulator; no live suite has passed yet |
| `azure-kv` | community | Azure Key Vault; no live suite has passed yet |
| `doppler` | community | Doppler; cloud only; no live suite has passed yet |
| `infisical` | community | Infisical; no live suite has passed yet |
| `op-connect` | community | 1Password Connect server; no live suite has passed yet |
| `bws` | community | Bitwarden Secrets Manager, read-only; cloud only; no live suite has passed yet |
| `keychain` | deprecated | macOS Keychain secrets; reads the value from stdin; the Keychain stays a key store, not a backend |

Set the backend with `keylatch config set backend <name>`; there is no default. Only the supported backends (`op`, `bw`, `vault`, `aws-sm`, `sops`) open without `KEYLATCH_ALLOW_UNSUPPORTED_BACKEND=<name>`; [docs/backends.md](docs/backends.md) says what supported requires and why each other backend is not. `KEYLATCH_BACKEND` is read only when `backend` is unset in `config.json`: the config value wins. The configuration directory is `~/.config/keylatch` on Linux and `~/.keylatch` on macOS and Windows; `keylatch paths` prints the locations, and [docs/configuration.md](docs/configuration.md) lists every key.

### Runtime modes

`keylatch run` controls how credentials reach a child process. Run `keylatch modes` for what is available now.

| Mode | Flag | Description |
|------|------|-------------|
| `gateway` | `--runtime gateway` | Default for API-key HTTP services. The child gets a session token and a gateway URL, plus the SDK base URL and key variables when the provider template declares SDK routes; the gateway holds the real key. |
| `placeholder` | `--runtime placeholder` | For tools with no base-URL setting (git over https, `gh`, npm, pip, cargo, docker). The child gets worthless placeholders and `HTTPS_PROXY`; keylatchd swaps in the real value only toward the connection's own hosts. Picked when the template has host-bound slots. |
| `adapter` | `--runtime adapter` | For non-HTTP protocols and credential helpers (Postgres, MySQL, Redis, git credential, ssh-agent, docker credential). The child gets a local endpoint or helper; keylatchd authenticates upstream. |
| `minted` | `--runtime minted` | A credential limited to one scope, minted for the command and revoked when it exits (GitHub App installation tokens, AWS STS sessions). |
| `contained` | `--runtime contained` | Last resort, only on request and under policy and approval: the real value in a sandbox Keylatch builds, for tools that must hold it (certificate pinning, request signing). |

The template picks the mode and `--runtime` overrides it. For git and `gh` on a machine that reaches a remote gateway, `keylatch gateway up --proxy-listen` is the network form of the placeholder runtime ([docs/proxy.md](docs/proxy.md)). See [docs/runtime-modes.md](docs/runtime-modes.md).

### LLM session guard

Keylatch recognises these agent harnesses:

| Harness | Detected by |
|---------|-------------|
| [Claude Code](docs/integrations/agents/claude-code.md) | `CLAUDECODE`, `CLAUDE_CODE_ENTRYPOINT` |
| Codex CLI | `CODEX_SANDBOX`, `CODEX_SANDBOX_NETWORK_DISABLED` |
| Cursor | `CURSOR_AGENT`, `CURSOR_TRACE_ID` |
| Gemini CLI | `GEMINI_CLI` |
| OpenCode | `OPENCODE` |
| Aider | none (no hook API); start it with `keylatch launch -- aider` |
| GitHub Copilot CLI | none; set `CREDENTIALS_LLM_SESSION=copilot` in your shell rc |

Any tool that sets `CREDENTIALS_LLM_SESSION` to a non-empty value is treated as an agent session. Run `keylatch env` for the full list of variables.

> **Detection is a convenience, not a security boundary.** These variables live in the agent's own environment: an agent can unset them, and editor terminals can carry them for a human, in which case Keylatch errs toward restricting. Human-only commands (`approve`, `deny`) additionally need an interactive terminal on stdin. A boundary that holds against a same-user agent needs a broker running outside the agent's account plus proof of human presence; the broker provides that (see [the broker guide](docs/guides/broker-linux.md)).

When a session is detected, no command prints a raw credential value, `keylatch run` is allowed for the available modes, `keylatch ui` is limited to read-only status, and `keylatch gateway token create` rejects unlimited tokens.

### Local gateway

Agent processes receive a short-lived session token and a gateway URL, not the provider key.

```bash
keylatch gateway init                       # generate the signing key
keylatch gateway up --detach                # listen on 127.0.0.1:7878
keylatch gateway token create claude-code --allow openrouter.chat --ttl 1h
keylatch gateway status
keylatch gateway down
```

### Browser UI

```bash
keylatch ui            # 127.0.0.1:7890
keylatch ui --no-open  # print the URL only
```

## CLI reference

The full reference is [docs/cli-reference.md](docs/cli-reference.md). The common commands:

```bash
keylatch setup                               # guided first-time setup
keylatch bootstrap --backend <op|bw> [--dry-run] [--json]  # scriptable initialisation
keylatch doctor [--json]                     # diagnose configuration and environment
keylatch connect <provider>                  # store a credential
keylatch connect <provider> --provider-ref api_key=op://vault/item/field
keylatch list                                # list connections
keylatch status                              # dashboard
keylatch test <connection>                   # test one connection
keylatch run <connection> -- <cmd>           # run with credentials injected
keylatch run <connection> --clean-env -- <cmd>
keylatch call <connection> <action>          # one provider action
keylatch policy init                         # write the default-deny policy
keylatch install-guard claude-code           # install the guard hook
keylatch audit                               # view the audit log
keylatch backend list                        # backends and support tiers
keylatch backup                              # encrypted backup (no restore command)
keylatch completion zsh                      # shell completion
```

## Exit codes

| Code | Name | Meaning |
|------|------|---------|
| `0` | OK | Success |
| `1` | UserError | Invalid input or configuration |
| `2` | SecurityBlock | Blocked by the LLM-session guard |
| `3` | Missing | Resource not found |
| `4` | BackendUnavailable | Credential backend unreachable |
| `5` | OperationFailed | Internal or unrecoverable error |

## Backends in CI

```bash
export OP_SERVICE_ACCOUNT_TOKEN="ops_..."
keylatch bootstrap --backend op
```

Keylatch refuses a backend credential exported in the environment unless
`backends.<id>.allow_env_credentials` is `true`, so a CI job that exports one sets
that in its config. On a workstation, store the credential with
`keylatch backend login <id>` instead; it is kept wrapped by the KEK.

Keylatch never needs `BW_SESSION` in your shell, and it removes it (with other
backend credentials) from the environment of every command it runs.

| Variable | Purpose |
|----------|---------|
| `KEYLATCH_OP_VAULT` | 1Password vault name (default `Keylatch`) |
| `KEYLATCH_OP_BIN` | Path to the `op` binary |
| `KEYLATCH_BW_SERVER` | Vaultwarden server URL (`https://` only) |
| `KEYLATCH_BW_BIN` | Path to the `bw` binary |

More in [docs/backends/index.md](docs/backends/index.md) and [docs/integrations/ci.md](docs/integrations/ci.md).

## External store references (`--provider-ref`)

Resolve a field from an external store instead of typing it:

| URI scheme | Store |
|------------|-------|
| `op://vault/item/field` | 1Password |
| `bw://<org-or-personal>/<collection>/<item>/<field>` | Bitwarden |
| `aws-sm://region/secret[#key]` | AWS Secrets Manager |
| `hashivault://mount/path[#field]` | HashiCorp Vault |

```bash
keylatch connect openrouter --provider-ref api_key=op://Keylatch/openrouter/api_key
```

## Child environment hygiene

`keylatch run` strips `KEYLATCH_*` configuration variables from the child. `--clean-env` reduces it further to `PATH`, `HOME`, `USER`, `SHELL`, `TERM`, `LANG` and the injected variables; `--extra NAME` keeps one more.

## Security

- Secret values are never echoed to stdout or stderr.
- The audit log records every read, write and injection without values.
- Detection blocks casual extraction; it does not stop a same-user agent that tries to evade it.
- Releases are cosign-signed with SLSA provenance, except v0.9.7; see [SECURITY.md](SECURITY.md).
- Keylatch sends no telemetry ([docs/telemetry.md](docs/telemetry.md)).

### What Keylatch can and cannot guarantee

| Deployment | Agent runs in its harness sandbox | Agent has an unrestricted shell as the same user |
|---|---|---|
| Same-user install | Partial for gateway and typed-call use: values injected through the gateway or a typed call stay out of the child's environment and output. Keylatch installs no `denyRead` and the Claude Code sandbox reads everywhere by default, so the agent can read Keylatch state unless the harness denies it; `keylatch call` and `keylatch run` read the vault in-process, so denying it breaks them. Requires that Keylatch is not excluded from the sandbox. Remaining risk: misuse of granted capabilities. | Not a boundary: same-user files, the unlocked OS keystore and `ptrace` are reachable. Keylatch makes this a deliberate, detectable attack (detection, canaries, audit). |

See [docs/security/threat-model.md](docs/security/threat-model.md) for the full threat model.

For vulnerability disclosure, SBOMs and artifact verification see [SECURITY.md](SECURITY.md).

## Docker

The image ships only the `keylatch` CLI. It runs as the `nonroot` user (UID 65532), so point `KEYLATCH_CONFIG_DIR` at a persisted directory under that user's home:

```bash
docker run --rm \
  -e KEYLATCH_CONFIG_DIR=/home/nonroot/.keylatch \
  -v keylatch-data:/home/nonroot/.keylatch \
  ghcr.io/keylatch/keylatch:latest doctor --json
```

Backends that call a vendor CLI (`op`, `bw`) do not work in the image, which has no shell and no libc; use a native install for them.

## Development

```bash
# Prerequisites: Go 1.26+, Bun 1.3+ (for web)
make build
make test
make lint
make check
```

Features that are not finished compile only with the `experimental` build tag; see [docs/experimental.md](docs/experimental.md).

## Documentation

- [Getting started](docs/getting-started.md), [Installation](docs/installation.md), [CLI reference](docs/cli-reference.md)
- [Configuration](docs/configuration.md), [Environment variables](docs/cli/environment.md)
- [Operating modes](docs/operating-modes.md), [Runtime modes](docs/runtime-modes.md), [Proxy](docs/proxy.md), [Call](docs/call.md)
- [Security](docs/security.md), [Threat model](docs/security/threat-model.md), [Verifying releases](docs/verifying-releases.md)
- [Secure agent setup guide](docs/guides/secure-agent-setup.md), [The Linux broker](docs/guides/broker-linux.md), [The macOS and Windows broker](docs/guides/broker-macos-windows.md), [CI workload identity](docs/guides/ci-workload-identity.md), [Import secrets and rehearse recovery](docs/guides/restore-drill.md), [Sync deploy secrets](docs/guides/sync-deploy-secrets.md), [Service credentials for systemd units](docs/guides/service-credentials-systemd.md), [Machine credentials for remote guests](docs/guides/machine-credentials.md)
- [Integration guides](docs/integrations/index.md) and [per-agent guides](docs/integrations/agents/)
- [Desktop app](docs/desktop-app.md), [Desktop parity](docs/desktop-parity.md), [Telemetry](docs/telemetry.md), [Experimental features](docs/experimental.md)

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md).

## License

Apache-2.0, see [LICENSE](LICENSE).
