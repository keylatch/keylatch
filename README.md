# Keylatch

Keylatch keeps your API keys and tokens in the vault you already use and gives AI agents and scripts short-lived access through a local gateway, so the processes you run do not hold your keys.

> **0.1.0 is a public testing release.** 0.1.0 was reviewed by an automated security audit (an AI security-auditor agent), not by an independent security firm. Read [Known limitations](docs/known-limitations.md) before you rely on it.

## What it does

Your keys stay in your vault: the OS keychain, 1Password or Bitwarden. When an agent or script needs a provider, you start it with `keylatch run`. The process gets a gateway URL on `127.0.0.1:7878` and a short-lived session token or, for tools that cannot change their base URL, a placeholder that is swapped for the real value only on the way to the provider's own hosts. Policy decides which caller may use which connection, and the audit log records every use without the value. If the audit log cannot record a use, the request is refused.

## How it protects your keys

**With the system broker**, the keys, the secret store, the policy and the audit log belong to a separate operating system account: `keylatch` on Linux, `_keylatch` on macOS and `NT SERVICE\keylatch` on Windows. A process running as you cannot read them, forge gateway tokens or rewrite the audit chain. Contained runs go through the broker as the calling user, and the sandbox holds placeholders only. Root on the host and a compromised broker are outside what it defends.

**Without the broker**, Keylatch makes a leak harder, not impossible. A process running as you can read Keylatch's files and the unlocked OS keychain, and an agent that does so is not stopped by Keylatch. `keylatch doctor` says which applies, and [Residual risk](docs/security/residual-risk.md) says what each platform leaves open.

## Install

### CLI

macOS and Linux (Homebrew):

```bash
brew install keylatch/tap/keylatch
```

Windows (Scoop):

```powershell
scoop bucket add keylatch https://github.com/keylatch/scoop
scoop install keylatch/keylatch
```

Windows (winget, once Microsoft accepts the package):

```powershell
winget install Keylatch.Keylatch
```

Linux has a `.deb`, an `.rpm` and an archive for amd64 and arm64, and `installers/install.sh` installs them with checksum and cosign verification. See [Installation](docs/installation.md).

Release builds are not code-signed on macOS and Windows, and macOS needs 13.0 or later. [Installation](docs/installation.md#unsigned-builds) explains Gatekeeper, SmartScreen and Smart App Control.

### CLI with the Docker gateway

The image `ghcr.io/keylatch/keylatch` runs the gateway for linux/amd64 and linux/arm64 against your Bitwarden or 1Password vault. Agents in other containers call it with short-lived session tokens. On macOS and Windows it runs through Docker Desktop. [Run the gateway in Docker](docs/guides/docker.md) has the compose recipe, the vault login, the health check and upgrades.

### Desktop app with the CLI

The desktop app ships with the CLI and installs it on your `PATH` from its finish page. See [Desktop app](docs/desktop-app.md) and the release's `published-assets.json` for the installers that were published.

## Get started

```bash
keylatch setup
```

`setup` walks you through six steps: choose a vault (the OS keychain, 1Password or Bitwarden), connect a provider, install the system broker, set up your agents, check the result and try one request. Running it again skips the steps that are done.

For scripts and CI, every prompt has a flag:

```bash
keylatch setup --vault keychain --connect openrouter --from-env --agents claude-code --broker=no --yes
```

[Onboarding](docs/get-started/onboarding.md) describes each step.

## Modes

| Mode | Used for | What the process you run holds |
|---|---|---|
| `gateway` | HTTP APIs with an API key (the default) | A gateway URL and a session token |
| `placeholder` | CLIs with no base-URL setting: git over https, gh, npm, pip, cargo, docker | Placeholders, swapped for the real value on the way to the provider's own hosts |
| `adapter` | Databases and credential helpers | A local endpoint or helper; no credential |
| `minted` | Short-lived cloud and GitHub App credentials | GCP, Azure and OAuth refresh get placeholders; AWS and HashiCorp Vault are refused |
| `contained` | Tools that need the value in-process; only with `--runtime contained`, policy and approval | Placeholders inside a sandbox, run through the broker as you |

A GitHub App run needs `keylatchd serve` running:

```bash
keylatch run --repo owner/name github-app -- gh pr list
```

[Runtime modes](docs/runtime-modes.md) explains how a mode is chosen.

## The system broker

| | Linux | macOS | Windows |
|---|---|---|---|
| Runs as | `keylatch` account, systemd | `_keylatch` account, LaunchDaemons | `NT SERVICE\keylatch` |
| Presence check | polkit, your own password | The system authorization dialog: password or Touch ID | Windows Hello, or your password on the secure desktop |
| Elevation to install | `sudo` | `sudo` | An elevated terminal |

The broker needs systemd on Linux: Alpine with OpenRC, Void with runit, most containers and WSL2 without systemd run in in-user mode, and `keylatch setup` says so. See [the broker guide](docs/guides/broker.md). Remove it with:

```bash
sudo keylatch broker uninstall --purge --yes
```

On Windows run `keylatch broker uninstall --purge --yes` in an elevated terminal, without `sudo`.

## Agents

`keylatch setup agent <harness>` installs a guard hook, an MCP server and a rules block into the harness's own configuration, and `keylatch doctor --agents` reports what is in place.

| Harness | Support level |
|---|---|
| Claude Code, Codex CLI, Cursor, Gemini CLI, OpenCode, GitHub Copilot CLI, Antigravity, Windsurf | Guard plus detection |
| Aider, Goose | Launch only |

Any other tool is covered by [other tools](docs/harnesses/other-tools.md). A hook is one layer, and detection is a label, not a boundary. See [Agents](docs/harnesses/index.md).

## Supported platforms

[Supported platforms](docs/reference/support.md) lists what each operating system and mode supports. [Known limitations](docs/known-limitations.md) lists what is not proven.

## Verify a release

Releases are signed with keyless cosign signatures and carry SLSA provenance. To check the checksums file of a release (the version without its leading `v`):

```bash
VERSION=<version>
cosign verify-blob \
  --certificate-identity-regexp '^https://github\.com/keylatch/keylatch/\.github/workflows/(release\.yml@refs/tags/v[0-9]+\.[0-9]+\.[0-9]+(-(alpha|beta|rc)\.[0-9]+)?|attest-release\.yml@refs/heads/main)$' \
  --certificate-oidc-issuer 'https://token.actions.githubusercontent.com' \
  --certificate "keylatch-${VERSION}_checksums.txt.pem" \
  --signature "keylatch-${VERSION}_checksums.txt.sig" \
  "keylatch-${VERSION}_checksums.txt"
```

[Verifying releases](docs/verifying-releases.md) covers the archives, the SBOMs and the provenance.

## Known limitations and residual risks

- Without the system broker, a process running as you can read the unlocked OS keychain and Keylatch's own files.
- Linux without systemd as the running init, and WSL2 without systemd, cannot run the broker.
- macOS agent classification uses public process ancestry; there is no Endpoint Security extension.
- The macOS and Windows builds are not code-signed.
- Provider templates outside the live-proven set are labelled community: no real call backs them.

The full list is in [Known limitations](docs/known-limitations.md).

## Documentation, support and security

- Docs: [docs/index.md](docs/index.md)
- Support: [GitHub Issues](https://github.com/keylatch/keylatch/issues)
- Security reports: GitHub private vulnerability reporting, see [SECURITY.md](SECURITY.md)
- Keylatch sends no telemetry. See [Privacy](docs/privacy.md).

## License

Apache License 2.0. See [LICENSE](LICENSE).
