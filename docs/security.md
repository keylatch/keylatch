# Security

Keylatch keeps keys out of model context and out of casual agent reach. Without the broker daemon
everything runs in **in-user mode**: the vault, its key-encryption key and the audit log belong to your own user account, so the
protections below make access by an agent hard and visible but are not a boundary against an agent
running as you. See the [threat model](security/threat-model.md) for what each mode protects and
what remains open, and [residual risk by platform](security/threat-model.md#residual-risk-by-platform)
for Linux, macOS and Windows.

## Security model

Credential values should never appear in model context, agent logs, or MCP tool outputs. Three
layers work toward that:

1. **Agent session detection.** Signals are checked before every value-bearing operation. Each
   signal can only make a decision stricter; a missing or invalid signal changes nothing.

   | Signal | Description |
   |--------|-------------|
   | Environment variables | Variables the harnesses set in the shells they spawn: `CLAUDECODE`, `CLAUDE_CODE_ENTRYPOINT` (Claude Code); `CODEX_SANDBOX`, `CODEX_SANDBOX_NETWORK_DISABLED` (Codex CLI); `CURSOR_AGENT`, `CURSOR_TRACE_ID` (Cursor); `GEMINI_CLI` (Gemini CLI); `OPENCODE` (OpenCode). Also the manual labels `KEYLATCH_AGENT_SESSION` and `CREDENTIALS_LLM_SESSION`, and the legacy aliases `CLAUDE_CODE`, `CODEX_ENV`, `CURSOR_SESSION`, `AIDER_SESSION`, `GEMINI_SESSION`, `OPENCODE_SESSION`. |
   | Process ancestry | A process whose ancestors include a harness executable (`claude`, `codex`, `cursor-agent`, `gemini`, `opencode`, `aider`, `copilot`) is an agent session, even with every variable removed. |
   | Session ticket | `keylatch run --agent claude-code` starts the harness with a signed `KEYLATCH_SESSION_TICKET` bound to the launching process. Every process below it is an agent session. A forged, expired or copied ticket is rejected and logged. |

   **Detection is a label, not a boundary.** A same-user agent can hide every signal: it can run
   outside a harness's process tree or clear its environment. Treat detection as a convenience that
   keeps well-behaved agents on the brokered path. `keylatch policy approvals` and `keylatch policy approvals --deny` also
   refuse to run unless stdin is an interactive terminal; an agent that can allocate a
   pseudo-terminal can still defeat that check. The durable fix is a broker that runs outside the
   agent's user account and requires proof of human presence for privileged operations.

2. **Runtime mode guard.** `keylatch run` refuses a mode the support manifest does not enable;
   `keylatch doctor` lists them. `gateway`, `minted`, `adapter`, `placeholder`
   and `contained` (`minted` serves no connection on its own; see below) are supported on Linux, macOS and Windows. See [Runtime modes](runtime-modes.md).

3. **Gateway isolation.** In every gateway mode, agent processes receive only a short-lived
   Keylatch session token and a gateway URL. The gateway validates actor, capability and TTL before
   it resolves a credential, and sends the provider key only to the allowlisted provider. The key
   never returns to the agent, the UI, an MCP response, the logs or the child-process environment.

## What the broker protects, and what stays open

With the system broker, the keys, the store, the policy and the audit log belong to the broker's service
account (`keylatch` on Linux, `_keylatch` on macOS, `NT SERVICE\keylatch` on Windows). A process running
as you cannot read them, forge gateway tokens or rewrite the audit chain. In `gateway`, `placeholder` and
`adapter` modes the real value never enters a process that runs as you; minted credentials reach the command only as placeholders. Root or an administrator, a compromised broker and kernel bugs are outside
the model.

- **Agent classification.** Linux uses the systemd scope of `keylatch run --agent <harness>`, plus the pinned
  launcher's process tree. macOS reads public process ancestry, and lost lineage counts as agent; a process
  the agent has one of your long-lived processes start (Terminal, `tmux`) counts as yours. Windows uses a job
  object the broker creates that the agent cannot leave; a process started through WMI, Task Scheduler or
  COM lies outside it and counts as `host`. Classification never grants what presence protects. No macOS
  Endpoint Security client ships in this release: the extension is built and tested in CI but not shipped.
- **Presence.** Only the OS prompt is a boundary against a determined same-user agent: polkit
  authentication on Linux, the Authorization Services dialog (password or Touch ID) on macOS, Windows Hello
  or the secure-desktop password on Windows. Where polkit is not installed, the in-user terminal check is
  friction, not a boundary. `keylatch gateway apply` needs presence for any real change and refuses AI
  sessions.
- **Contained runs.** The child holds placeholders only, on every OS, in-user or under the broker, and the
  broker's egress proxy substitutes the real value toward the connection's bound hosts and positions. A
  connection whose required secret no slot carries is refused. Under the broker the sandbox runs as the
  calling user: a root helper with only `CAP_SETUID` and `CAP_SETGID` on Linux, a root launchd helper on macOS,
  a LocalSystem helper on Windows that gives the child the caller's token in an AppContainer inside a job.
  The caller's identity comes from the caller's own connection, accepted on the broker socket whose
  directory the broker account cannot modify, so it holds even against a compromised broker account.
  What stays open: a compromised broker can start a run as any user whose connection it holds, within the
  launcher's checks; a process running as you can `ptrace` the sandbox and finds placeholders and the run's
  egress access to the bound hosts while the run lasts, never the credential; a compromised Linux helper is
  root without the capability to override permissions, in a restricted view; on Linux a project must be under
  `/home` (`/tmp` is refused) and limits are unit-wide; macOS has no per-run limits; Windows has job limits.
  On macOS and Windows a run's forwarder is a loopback port protected by a per-run password. In-user,
  `ptrace_scope` does not protect the run from you, because you own the sandbox's user namespace. Under the
  broker the leak scan runs in the launcher, as you, from 32-bit keyed tags; it exits 3 when incomplete, and a
  value of 16 bytes or fewer, or one guessable in about 2^32 tries, is as good as given to a reader that
  defeats the launcher's undebuggable protection. See [the contained runtime](contained-runtime.md).
- **Service credentials.** A systemd unit on Linux; on macOS a per-service account, with the program pinned
  by digest and, when signed, by code requirement; on Windows a per-service SID.
- **GitHub listener.** Its repository list restricts only git and `/repos/{owner}/{repo}` routes. GraphQL and
  other REST routes are limited by what the App installation was granted. A GitHub Enterprise Server host on
  a private address needs the explicit `allow_private_host` opt-in.
- **Without the broker**, Keylatch makes a leak harder, not impossible. A process running as you can read
  Keylatch's files and the unlocked OS keychain, and `keylatch broker adopt` moves the secrets into the
  broker store. The denies `keylatch setup agent` installs hold only while the agent stays in its harness
  sandbox.

Guides: [Linux](guides/broker-linux.md), [macOS and Windows](guides/broker-macos-windows.md),
[the contained runtime](contained-runtime.md).

## Encrypted at rest

| Backend | Encryption |
|---------|-----------|
| `keychain` | The OS credential store holds one item per secret (macOS login keychain, Linux Secret Service, Windows Credential Manager). Values are protected at rest from other OS users and from disk and backup theft; any process of your user can read an unlocked Linux or Windows store, and on macOS another program that reads an item triggers a prompt naming it. No sync or recovery. |
| `file` | Not recommended: keylatch holds the secrets. XChaCha20-Poly1305 under a key-encryption key held in the OS keyring when one is available (any process of your user that can read the keyring and the vault files can decrypt every secret); otherwise it is a plaintext file next to the vault (`keylatch doctor` reports this). No sync or recovery. |
| `bw` | The `bw` CLI holds the secrets; Keylatch stores references. |
| `op` | The `op` CLI holds the secrets; Keylatch stores references. |
| `vault` | Vault holds the secrets. Keylatch reads them over `https` (plain http only to loopback) with the token from `credential_ref`; the Vault SDK's own environment variables are ignored. |
| `aws-sm` | Secrets Manager holds the secrets, encrypted with KMS. Requests are signed with the stored key pair, or with the SDK chain only when `ambient_credentials` is set. |
| `sops` | The file stays encrypted on disk. The daemon decrypts it in memory with the age identity from `credential_ref`, returns one value and wipes the rest. |

Every supported backend passes the live compliance suite in CI and the bar in [backends.md](backends.md#what-a-supported-backend-has-passed): credentials only from `credential_ref` or an explicit opt-in, `https` except loopback, no redirect with a token, bounded responses, typed not-found, no value in errors or on disk. Community and deprecated backends are listed by `keylatch setup vault`, with the reason each is not supported in [backends.md](backends.md#support-status). No credential value is
written to disk in plaintext or base64 form by the `file` backend, and a CI scan
(`packaging/ci/scan-no-secret-in-storage.sh`) checks that after every write.

## Audit log

Every read, write, injection and gateway operation is appended to `audit.log` in the Keylatch
config directory (mode `0600`). Events are HMAC-chained so edits are detectable with
`keylatch audit verify`, and they never include secret values. The event types are:

| Group | Events |
|-------|--------|
| Secrets | `write`, `read`, `delete`, `list`, `decrypt`, `encrypt`, `revoke`, `rotate` |
| Keyring | `keyring_init`, `kek_rotate`, `term_destroy` |
| Audit log | `audit_rotate`, `audit_verify`, `audit_read` |
| Policy and tokens | `policy_check`, `token_issue`, `token_revoke` |
| Gateway | `gateway_call`, `gateway_token_mint`, `gateway_token_revoke`, `substitution_blocked` |
| Brokered runs | `broker.exchange`, `broker.cache_hit`, `broker.direct_run_credential_access`, `broker.direct_run_blocked` |
| Child environment | `child_env.filter`, `child_env.clean`, `canary.injected` |
| Bindings | `binding.created`, `binding.widened`, `binding.narrowed`, `binding.refused` |
| Placeholders and proxy | `placeholder.misuse`, `proxy.substituted`, `proxy.session`, `egress.denied` |
| Minting and keys | `mint`, `key.operation`, `key.policy_change` |
| Runs and approvals | `run.decided`, `run.exited`, `approval.requested`, `approval.granted`, `approval.denied` |

```bash
keylatch audit tail            # the latest events
keylatch audit verify          # check the hash chain
keylatch audit tail --json     # machine-readable
```

## Gateway security middlewares

The local gateway enforces three middlewares on all proxy routes:

- **`authBlockerMiddleware`** strips agent-supplied `Authorization` replacement attempts. The gateway
  consumes the Authorization header as the Keylatch session JWT and strips it before forwarding; the
  handler injects the real provider credential internally.
- **`hostOverrideBlockerMiddleware`** blocks `X-Forwarded-Host`, `X-Original-URL` and
  `X-Rewrite-URL` headers that could redirect upstream traffic to attacker-controlled hosts.
- **`SSRFGate`** blocks SSRF-class upstream destinations (loopback, link-local, metadata endpoints)
  before any outbound connection is made. The gateway connects only to the addresses the gate checked
  for that request and never resolves the name again, so a DNS answer that changes between the check
  and the connection is not used.

The gateway never follows a provider redirect: the injected credential belongs to the validated host, so a 3xx answer is returned to the caller unchanged. Request bodies are inspected in full up to `gateway.max_body` (default 10 MiB); a larger body is rejected with 413 rather than truncated.

The gateway and `keylatchd` harden their own process at start: on Linux the dumpable flag is cleared (so `/proc/<pid>/environ` and `mem` are unreadable by the same user and ptrace attach is refused) and core dumps are disabled; on macOS debugger attach is denied (`PT_DENY_ATTACH`); on Windows extension points and remote image loads are disabled and crash dialogs suppressed.

## Canary leak detection

Canary sentinel values are injected at test time to verify no credential escapes into logs,
stdout, stderr or generated files, in three test layers: unit canary tests on every CLI path that
handles a credential, a meta test that checks `canary.AssertNoLeak` is called everywhere it must
be, and end-to-end tests that build the CLI binary. CI also runs a static grep (`security.yml`)
that catches a canary string leaking outside `internal/canary/` into production code.

## Agent exfiltration guard

`keylatch setup agent claude-code` writes a `PreToolUse` hook that blocks agent commands which
try to read the vault, the config directory or backend sessions directly. The guard supports
Claude Code only. The other harnesses are detected but have no guard. The
hook is tested on Ubuntu and macOS runners in CI, and `keylatch doctor` reports whether it is
installed, current and covers every tool.

## Artifact signing

A release is published only after its CLI archives, the checksums file, both SBOMs and the
release manifest are signed with [cosign](https://docs.sigstore.dev/cosign/overview/) via GitHub
Actions OIDC (keyless signing) and SLSA provenance covers every archive. No long-lived signing
keys are stored. **v0.9.7 was published without any of these**; see the
[v0.9.7 advisory](security/advisory-v0.9.7-unsigned-release.md). [How signing works](architecture/signing.md)
describes the model, and [Verifying releases](verifying-releases.md) lists what each release
carries and the verification commands.

## Provider template signing

Provider template bundles are signed with cosign (keyless by default; keyed ECDSA-P256 is opt-in
with `REGISTRY_COSIGN_USE_KEYED=1`). See [Registry bundle signing](architecture/registry-signing.md)
for verification commands and key rotation.

## Cipher suite

Keylatch encrypts with XChaCha20-Poly1305. `keylatch doctor --json` reports it:

```json
{
  "cipher_suite": "xchacha20-poly1305",
  "fips_build": false
}
```

A FIPS-validated build is not available.

## SBOM

Releases from v0.9.0 include a software bill of materials, except v0.9.1, v0.9.2 and v0.9.7;
releases built by the current pipeline ship both SPDX and CycloneDX. Scan for CVEs with
[grype](https://github.com/anchore/grype):

```bash
VERSION=0.1.0
grype "sbom:keylatch-v${VERSION}.spdx.json"
```

## Supported versions

| Version | Supported |
|---------|-----------|
| The latest minor release | Yes, all bug and security fixes |
| The previous minor release | Security fixes only |
| Anything older | No |

## Reporting vulnerabilities

See [SECURITY.md](https://github.com/keylatch/keylatch/blob/main/SECURITY.md) for the disclosure
policy and contact details.

**Do not open a public GitHub issue for security vulnerabilities.**
