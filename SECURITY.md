# Security Policy

0.1.0 is a public testing release. 0.1.0 was reviewed by an automated security audit (an AI security-auditor agent), not by an independent security firm. Read [Known limitations](docs/known-limitations.md) before you rely on it.

## What Keylatch protects, and what it does not

**With the system broker** (`keylatch setup broker`, then `keylatch broker adopt`; Linux with systemd, macOS and Windows), `keylatchd` runs under its own operating-system account. It holds the key hierarchy, the secret store, the policy and the audit log. A process running as you cannot read them, forge gateway tokens or rewrite the audit chain, and an agent gets capabilities, never keys. Privileged changes need a proof of presence that the broker verifies itself. A compromised broker and root on the host are outside what it defends.

**Without the broker** (in-user mode), the vault, its key and the audit log live under your own account. The agent guard, the session checks and the policy make direct access by an agent hard and visible, but they are not a security boundary: a process that runs as you can still read files you own, use credentials your shell exports and read an unlocked OS keychain.

`keylatch doctor` says which applies. [Residual risk](docs/security/residual-risk.md) states what each choice leaves open, and the [threat model](docs/security/threat-model.md) describes the attackers and the protection each mode gives.

## Supported versions

| Version | Supported |
|---------|-----------|
| 0.1.x | Yes |
| Anything older | No |

## Reporting a vulnerability

Report vulnerabilities privately through GitHub private vulnerability reporting: open the **Security** tab of the repository and choose **Report a vulnerability**, or go to <https://github.com/keylatch/keylatch/security/advisories/new>.

**Do not open a public issue or discussion for a security vulnerability.**

Include:

- a clear description of the vulnerability and its impact;
- steps to reproduce (commands or proof-of-concept code);
- the version and operating system affected;
- any mitigation you have found.

### Response targets

| Step | Target |
|------|--------|
| Acknowledge your report | 2 business days |
| Share an assessment and a timeline for a fix | 7 days |
| Release a fix for a confirmed critical or high issue | as soon as it is verified; we keep you informed until then |

We coordinate the disclosure date with you and credit you in the advisory if you wish.

### Advisories only

Security fixes are announced as GitHub security advisories on the repository. There is no mailing list and no other channel. Ordinary bugs and questions go to GitHub Issues.

### Safe harbour

We will not pursue or support legal action against you for good-faith security research on Keylatch that follows this policy: you test only against your own installations and accounts, you do not access or keep other people's data, you do not degrade services you do not own, and you give us a reasonable time to fix an issue before you disclose it.

## Scope

In scope:

- credential exfiltration through any output channel (standard output, standard error, logs, temporary files, the audit log);
- bypassing the agent guards, the session checks, the policy or the approval and presence checks;
- vaults: authentication bypass, or a value read without the check that should guard it;
- canary leakage;
- injection of commands through provider templates;
- the broker, its helpers and its sockets: privilege escalation, or reading its state as another user;
- the release artifacts: a signature, checksum or provenance that does not verify.

Out of scope:

- vulnerabilities in third-party vaults and tools (report them to their authors);
- issues that need physical access to the machine, or root on it;
- social engineering;
- a process that runs as your own user reading files you own while Keylatch runs without the broker, which is a documented limit.

## Verifying releases

Every CLI archive, the checksums file and the SBOMs carry a keyless [cosign](https://docs.sigstore.dev/cosign/overview/) signature, and SLSA provenance covers every archive. [Verifying releases](docs/verifying-releases.md) lists what a release carries and how to check it. To check the checksums file of a release (the version without its leading `v`):

```bash
VERSION=<version>
cosign verify-blob \
  --certificate-identity-regexp '^https://github\.com/keylatch/keylatch/\.github/workflows/(release\.yml@refs/tags/v[0-9]+\.[0-9]+\.[0-9]+(-(alpha|beta|rc)\.[0-9]+)?|attest-release\.yml@refs/heads/main)$' \
  --certificate-oidc-issuer 'https://token.actions.githubusercontent.com' \
  --certificate "keylatch-${VERSION}_checksums.txt.pem" \
  --signature "keylatch-${VERSION}_checksums.txt.sig" \
  "keylatch-${VERSION}_checksums.txt"
sha256sum --check --ignore-missing "keylatch-${VERSION}_checksums.txt"
```

The macOS and Windows builds are not code-signed in this release; see [Known limitations](docs/known-limitations.md).

## Cipher suite

Keylatch encrypts with `xchacha20-poly1305`. `keylatch doctor --json` reports the active `cipher_suite`. A FIPS-validated build is not available.

## Provider templates

Provider template bundles shipped inside the binary are covered by the release signature. Bundles are not signed separately.
