---
title: Security
description: How Keylatch keeps keys out of model context and out of agent reach, what the system broker adds, and where to read what stays open.
---

# Security

Keylatch keeps keys out of model context and out of casual agent reach. 0.1.0 is a public testing release that was reviewed by an automated security audit, not by an independent security firm; read [Known limitations](known-limitations.md) before you rely on it.

Without the system broker, everything runs in **in-user mode**: the vault's key and the audit log belong to your own account, so the protections below make access by an agent hard and visible but are not a boundary against a process running as you. With the [system broker](guides/broker.md), the keys, the store, the policy and the audit log belong to a separate service account. [Residual risk](security/residual-risk.md) states, per platform and with and without the broker, what holds and what stays open. The [threat model](security/threat-model.md) describes the attackers.

## Security model

Credential values should never appear in model context, agent logs or MCP tool outputs. Three layers work toward that:

1. **Agent session detection.** Signals are checked before every value-bearing operation. Each signal can only make a decision stricter; a missing or invalid signal changes nothing.

   | Signal | Description |
   |--------|-------------|
   | Environment variables | Variables the harnesses set in the shells they spawn: `CLAUDECODE`, `CLAUDE_CODE_ENTRYPOINT` (Claude Code); `CODEX_SANDBOX`, `CODEX_SANDBOX_NETWORK_DISABLED` (Codex CLI); `CURSOR_AGENT`, `CURSOR_TRACE_ID` (Cursor); `GEMINI_CLI` (Gemini CLI); `OPENCODE` (OpenCode). Also the manual labels `KEYLATCH_AGENT_SESSION` and `CREDENTIALS_LLM_SESSION`. |
   | Process ancestry | A process whose ancestors include a harness executable (`claude`, `codex`, `cursor-agent`, `gemini`, `opencode`, `aider`, `copilot`) is an agent session, even with every variable removed. |
   | Session ticket | `keylatch run --agent claude-code` starts the harness with a signed `KEYLATCH_SESSION_TICKET` bound to the launching process. Every process below it is an agent session. A forged, expired or copied ticket is rejected and logged. |

   **Detection is a label, not a boundary.** A same-user agent can hide every signal: it can run outside a harness's process tree or clear its environment. With the broker, `keylatch run --agent` registers the session with the broker, which classifies callers itself; see [Classification](security/classification.md). Treat detection as a convenience that keeps well-behaved agents on the brokered path.

2. **Modes.** `keylatch run` refuses a mode the support manifest does not enable. The five modes, `gateway`, `placeholder`, `adapter`, `minted` and `contained`, are described in [Modes](runtime-modes.md): what each hands the process you run, and what each platform serves.

3. **Gateway isolation.** In gateway mode, agent processes receive only a short-lived Keylatch session token and a gateway URL. The gateway validates actor, capability and TTL before it resolves a credential, and sends the provider key only to the allowlisted provider. The key never returns to the agent, the UI, an MCP response, the logs or the child-process environment.

## Encrypted at rest

| Vault | Where the secrets are |
|-------|-----------------------|
| OS keychain (`keychain`) | The OS credential store holds one item per secret (macOS Keychain, Linux Secret Service, Windows Credential Manager). Values are protected at rest from other OS users and from disk and backup theft; any process of your user can read an unlocked Linux or Windows store, and on macOS another program that reads an item triggers a prompt naming it. No sync or recovery. |
| Bitwarden (`bw`), 1Password (`op`) | The `bw` or `op` CLI holds the secrets; Keylatch stores references. |
| HashiCorp Vault (`vault`) | Vault holds the secrets. Keylatch reads them over `https` (plain http only to loopback) with the token it stores; the Vault SDK's own environment variables are ignored. |
| AWS Secrets Manager (`aws-sm`) | Secrets Manager holds the secrets, encrypted with KMS. Requests are signed with the stored key pair, or with the SDK chain only when `ambient_credentials` is set. |
| SOPS (`sops`) | The file stays encrypted on disk. The daemon decrypts it in memory with an age identity, returns one value and wipes the rest. |
| File (`file`) | Not recommended: Keylatch holds the secrets. XChaCha20-Poly1305 under a key held in the OS keyring when one is available, or under a passphrase. Any process of your user that can read the keyring and the vault files can decrypt every secret. |

Every supported vault passes a live compliance suite in CI: credentials only from the stored reference or an explicit opt-in, `https` except loopback, no redirect with a token, bounded responses, typed not-found, and no value in errors or on disk. A CI scan checks that no credential value is written to disk in plaintext or base64 form after every write. [Choosing a vault](vaults/index.md) lists the vaults.

## Audit log

Every read, write, injection and gateway operation is appended to a hash-chained log that never includes a secret value. `keylatch audit verify` detects edits. If the log cannot record, credential requests are refused. See [Audit log](reference/audit-log.md).

```bash
keylatch audit tail
keylatch audit verify
```

## Gateway security middlewares

The local gateway enforces three middlewares on all proxy routes:

- **`authBlockerMiddleware`** strips agent-supplied `Authorization` replacement attempts. The gateway consumes the Authorization header as the Keylatch session token and strips it before forwarding; the handler injects the real provider credential internally.
- **`hostOverrideBlockerMiddleware`** blocks `X-Forwarded-Host`, `X-Original-URL` and `X-Rewrite-URL` headers that could redirect upstream traffic to attacker-controlled hosts.
- **`SSRFGate`** blocks SSRF-class upstream destinations (loopback, link-local, metadata endpoints) before any outbound connection is made. The gateway connects only to the addresses the gate checked for that request and never resolves the name again, so a DNS answer that changes between the check and the connection is not used.

The gateway never follows a provider redirect: the injected credential belongs to the validated host, so a 3xx answer is returned to the caller unchanged. Request bodies are inspected in full up to `gateway.max_body` (10 MiB by default); a larger body is rejected with 413 rather than truncated. A bind that is not loopback is opt-in (`--unsafe-bind-all`, or a listen address in the operator configuration), needs a source allowlist (`allow_source`, or `allow_any_source` set explicitly) however it was chosen, and is refused in an agent session.

The gateway and `keylatchd` harden their own process at start: on Linux the dumpable flag is cleared (so `/proc/<pid>/environ` and `mem` are unreadable by the same user and ptrace attach is refused) and core dumps are disabled; on macOS debugger attach is denied (`PT_DENY_ATTACH`); on Windows extension points and remote image loads are disabled and crash dialogs are suppressed.

## Canary leak detection

Every contained run and every placeholder session carries decoys that no legitimate code sends anywhere. The first request that carries one is refused, the session is suspended or the run is ended, and a `canary.tripped` event records where it was seen. With the canary setting turned on, `keylatch run` also injects a canary token into the child's environment ([Configuration](configuration.md#the-canary-setting)). In development, a CI test layer asserts that canary values never escape into logs, standard output, standard error or generated files.

## Agent exfiltration guard

`keylatch setup agent <harness>` installs a pre-tool hook that blocks agent commands that try to read the vault, the config directory or backend sessions directly. Hooks exist for Claude Code, Codex, Cursor, Gemini CLI, OpenCode, Copilot CLI, Antigravity and Windsurf; Aider and Goose are launch-only. See [Agents](harnesses/index.md). `keylatch doctor --agents` reports whether each hook, MCP server and rules block is installed and current. The hook is one layer, not the boundary: a determined same-user agent can avoid it.

## Artifact signing

A release is published only after its CLI archives, the checksums file, both SBOMs (SPDX and CycloneDX) and the release manifest are signed with [cosign](https://docs.sigstore.dev/cosign/overview/) through GitHub Actions OIDC (keyless signing), and SLSA provenance covers every archive. No long-lived signing keys are stored. The macOS and Windows builds are not code-signed in this release. [Verifying releases](verifying-releases.md) lists what each release carries and the verification commands. [Registry signing](architecture/registry-signing.md) describes how provider template bundles are signed and verified.

Scan an SBOM for known vulnerabilities with [grype](https://github.com/anchore/grype):

```bash
VERSION=X.Y.Z
grype "sbom:keylatch-v${VERSION}.spdx.json"
```

## Cipher suite

Keylatch encrypts with XChaCha20-Poly1305. `keylatch doctor --json` reports `cipher_suite` and `fips_build`. A FIPS-validated build is not available.

## Reporting vulnerabilities

See [SECURITY.md](https://github.com/keylatch/keylatch/blob/main/SECURITY.md) for the supported versions and the disclosure policy. Report privately through GitHub private vulnerability reporting. **Do not open a public issue for a security vulnerability.**
