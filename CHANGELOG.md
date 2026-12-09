# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## 0.1.0

0.1.0 is a public testing release. It was reviewed by an automated security audit
(an AI security-auditor agent), not by an independent security firm. See
[Known limitations](docs/known-limitations.md).

Keylatch keeps your API keys and tokens in the vault you already use and gives AI
agents and scripts short-lived access through a local gateway, so the processes you
run do not hold your keys.

### Included

- **Command line.** Ten commands and `help`: `setup`, `connection`, `run`, `gateway`,
  `broker`, `policy`, `audit`, `doctor`, `config` and `ui`.
- **Guided setup.** `keylatch setup` chooses a vault, connects a provider, installs the
  system broker, sets up your agents, checks the result and prints one test request.
  Each step runs alone, and each prompt has a flag for unattended use: `--vault`,
  `--connect`, `--agents`, `--broker` and `--yes`.
- **Vaults.** The OS keychain, 1Password and Bitwarden. HashiCorp Vault, AWS Secrets
  Manager and SOPS files through `keylatch setup vault`.
- **One keychain dialog on macOS.** In in-user mode, `keylatch run` started from a terminal
  starts `keylatchd serve` when none is running, and `run`, `run --action`, `connection list`
  and `connection show` read the vault through it, so the keychain password is asked once while
  keylatchd runs. The dialog names keylatchd, and the first time macOS also asks to allow keylatchd
  to use the item (choose Always Allow). Commands run for an agent still open the vault
  themselves. A script without a terminal needs `keylatchd serve` running first.
- **Modes.** `gateway`, `placeholder`, `adapter`, `minted` and `contained`. Minted
  credentials for Google Cloud, Azure and OAuth refresh reach the command as
  placeholders, and GitHub App tokens are minted with `keylatch run --repo owner/name
  github-app` while `keylatchd serve` runs. AWS and HashiCorp Vault minting are refused.
- **System broker.** On Linux with systemd, macOS and Windows. Contained runs go through
  the broker as the calling user on all three. `broker upgrade` keeps state, and
  `broker uninstall --purge` removes the service, account and state. `setup broker`
  works from a Homebrew or Scoop install: the services run copies of the programs in
  `/usr/local/libexec/keylatch` (owned by root) or under Program Files (owned by the
  Administrators), never from a folder your account can write.
- **Policy and approvals.** Deny by default, by caller kind (human, agent, host,
  service), connection and mode. Approvals are human-only. The approvals page in
  `keylatch ui` (Preview) lists and streams pending requests and, at admin scope,
  approves or denies them.
- **Audit.** A tamper-evident log that records every use without the value. It fails
  closed: if the audit log cannot record, credential requests are refused. Writes are
  batched with a periodic fsync.
- **Agents.** A guard hook, an MCP entry and rules for Claude Code, Codex, Cursor,
  Gemini CLI, OpenCode, GitHub Copilot CLI, Antigravity and Windsurf, a shell alias or
  wrapper that starts the harness as an agent session, and launch support for Aider
  and Goose.
- **Gateway.** Local gateway on `127.0.0.1:7878` with scoped, expiring session tokens,
  persistent request budgets and per-job egress sessions (`gateway egress serve`). A
  listener on a non-loopback address needs a source allowlist (`allow_source`, or
  `allow_any_source` set explicitly), and agent tokens cannot mint GitHub App tokens.
- **Contained runs.** After the run, files the command wrote are scanned for the real
  values. If any of them cannot be read or scanned, the run exits 3.
- **Docker.** An image for linux/amd64 and linux/arm64.
- **Desktop app.** Ships with the CLI on Windows, Linux and macOS and installs the
  bundled CLI from its finish page. Only the Linux desktop packages are published; macOS
  and Windows installers are published when code-signed. The Linux AppImage, deb and rpm
  are published.
- **Distribution.** Homebrew (`keylatch/tap`), Scoop (the `keylatch` bucket) and winget
  (`Keylatch.Keylatch`, submitted with the release candidate). macOS 13.0 or later.
- **Privacy.** No telemetry.
- **Releases.** Signed with keyless cosign, with SLSA provenance and SBOMs; see
  [Verifying releases](docs/verifying-releases.md). The macOS and Windows builds are
  not code-signed.

### Upgrade notes

- `keylatch gateway up` stops, with the file and the recovery step, when `config.json` exists but
  cannot be used: it is writable by group or others, not owned by you, not a regular file, has a
  field this version does not know, has another `version` or fails validation. Earlier builds
  started on defaults (loopback, no proxy) instead. Fix the file (for a mode problem,
  `chmod 600 ~/.config/keylatch/config.json`) or move it aside and run `keylatch gateway apply -f FILE`.

### Not included

- The secret backends `gcp-sm`, `azure-kv`, `doppler`, `infisical`, `op-connect` and
  `bws`.
- Signed macOS and Windows desktop installers.
- Hardware attestation, SSO and a team console.
