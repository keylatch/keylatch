# Release signing

This page is for maintainers. It lists every secret and variable the release
workflows read, what each one signs, and where it lives. Values are never in the
repository, in logs or in this page: set them in GitHub, and rotate them there.

For how users verify a release, see [Verifying releases](verifying-releases.md).
For the desktop app itself, see [Desktop app](desktop-app.md).

## What gets signed

| Artifact | Signed with | Needs a stored secret |
|---|---|---|
| CLI archives, checksums, SBOMs, release manifest | cosign keyless, identity `release.yml` | No |
| Container image | cosign keyless, identity `release.yml` | No |
| Desktop installers (all five), their checksum file | cosign keyless, identity `release.yml` | No |
| macOS `keylatch`, `keylatchd` and `docker-credential-keylatch` | Apple Developer ID certificate with the hardened runtime, then notarized | Yes, when `RELEASE_MACOS_SIGNED` is `true` |
| macOS app and `.dmg` | Apple Developer ID certificate, then notarized and stapled | Yes, when `RELEASE_MACOS_SIGNED` is `true` |
| macOS Endpoint Security extension, inside the app | Apple Developer ID certificate and the Endpoint Security provisioning profile | Yes, when `RELEASE_MACOS_SIGNED` is `true` and both profile secrets are set (see below) |
| Windows `keylatch.exe`, `keylatchd.exe` and `docker-credential-keylatch.exe` | Azure Artifact Signing | Yes, when `RELEASE_WINDOWS_SIGNED` is `true` |
| Windows `.exe` installer | Azure Artifact Signing | Yes, when `RELEASE_WINDOWS_SIGNED` is `true` |
| Linux AppImage, `.deb`, `.rpm` | cosign only (no vendor signature) | No |

Until a platform's switch is on, its CLI archive is published unsigned (the
cosign signature and provenance still cover it) and its desktop app is built
and tested on every tag but never published. `published-assets.json`, a signed
release asset, records which platform and artefact is published and signed.

Keyless cosign signing uses the workflow's OIDC identity, so there is no signing
key to store. The Windows signing job logs in to Azure over OIDC as well; the
Azure values below only name the account to log in to.

## Where the values live

Signing values belong to the GitHub Environment `desktop-signing`, not to the
repository. A repository secret is readable from any branch that can run a
workflow; an environment secret is released only to refs the environment allows.
Limit `desktop-signing` to `v*` tags and, for signed dry runs, one protected
branch.

## Owner runbook

Both switches start off. Turn a platform on only after its dry run passes.

### macOS

1. Add the macOS secrets below to the `desktop-signing` environment, and the
   variable `APPLE_TEAM_ID` (ten characters, from the certificate).
2. Check that the environment allows `v*` tags, prerelease tags included (the
   CLI is signed on every tag), and the branch you will dry-run from.
3. Run the `Release signing dry run` workflow with `platform` set to `macos`.
   Read the notary log in the `darwin-cli` job. The run builds and signs the CLI
   and the app, waits for Apple, and runs the Gatekeeper checks.
4. Set the repository variable `RELEASE_MACOS_SIGNED` to `true`.
5. Tag. From then on a missing value or a failed signature or notarization
   fails the release, and nothing unsigned ships for macOS.

The signing identity for the CLI is the same Developer ID Application
certificate as for the app. No provisioning profile or entitlement is needed
for that. Endpoint Security access is a separate Apple entitlement; see
[Endpoint Security extension](#endpoint-security-extension) for what it adds.

### Windows

1. Create the Azure Artifact Signing account and a certificate profile, and a
   Microsoft Entra app with a federated credential bound to the `desktop-signing`
   environment (see below).
2. Add the Windows secrets and variables below to the `desktop-signing`
   environment.
3. Run the `Release signing dry run` workflow with `platform` set to `windows`.
   The run signs `keylatch.exe`, `keylatchd.exe`, `docker-credential-keylatch.exe`
   and the installer, then checks
   them with `signtool verify /pa /all`.
4. Set the repository variable `RELEASE_WINDOWS_SIGNED` to `true`.
5. Tag. A missing value or a failed signature fails the release.

To go back, set the variable to anything but `true`. The platform's CLI is
published unsigned again and its app stops being published; no workflow edit is
needed.

### Environment secrets: macOS

| Name | What it is |
|---|---|
| `APPLE_CERTIFICATE` | Developer ID Application certificate and key, a base64-encoded `.p12` |
| `APPLE_CERTIFICATE_PASSWORD` | Password of that `.p12` |
| `APPLE_SIGNING_IDENTITY` | The certificate's identity string, as `security find-identity` prints it |
| `APPLE_API_KEY_P8` | App Store Connect API key for notarization, a base64-encoded `.p8` |
| `APPLE_API_KEY_ID` | Key ID of that API key |
| `APPLE_API_ISSUER` | Issuer ID of the App Store Connect team |

The environment variable `APPLE_TEAM_ID` (not a secret) is also required; it
fills the team ID into the designated requirement in
`packaging/macos/designated.req`, which `keylatch` and `keylatchd` share.

### Endpoint Security extension

The desktop app can carry a system extension that follows every process start
and exit on the Mac, so the broker can tell which processes an agent harness
started even when a child detaches from its parent. Apple grants the Endpoint
Security entitlement per team on request. Until it is granted nothing here is
needed, and nothing is lost: the extension is built and unit-tested in CI on
every run of `desktop-installers.yml` (the `endpoint-security` job, unsigned)
but is not shipped in this release. It stays out of the app, the desktop shell does not link the code that installs it
and the broker reads public process ancestry.

Add these environment secrets to `desktop-signing` once Apple grants the
entitlement:

| Name | What it is |
|---|---|
| `APPLE_ES_PROVISIONING_PROFILE` | Developer ID provisioning profile for the App ID `com.keylatch.app.endpointsecurity`, with the Endpoint Security client capability and the app group `<team ID>.dev.keylatch`, as a base64-encoded `.provisionprofile` |
| `APPLE_ES_APP_PROVISIONING_PROFILE` | Developer ID provisioning profile for the App ID `com.keylatch.app`, with the System Extension capability, as a base64-encoded `.provisionprofile` |

The extension goes into `Contents/Library/SystemExtensions/` of the app only
when all of these hold: `RELEASE_MACOS_SIGNED` is `true`, the app is being
signed, and both secrets are present. Otherwise the job notes that it is left
out, builds the app as before, and fails if the app carries any part of the
extension: the bundle, a provisioning profile, or a link to the system
extension framework. A missing profile never blocks a release.

After the first signed build that carries it, check it on a real Mac: install
the app from the `.dmg`, run the app's Endpoint Security step, approve the
extension in System Settings, grant it Full Disk Access, then start two agent
sessions with `keylatch run --agent` (call them A and B). From B's harness, run
a command that detaches a child by forking twice. Confirm that the child is
attributed to B and not to A, the session that sorts first. Then confirm that
the signed `keylatchd` and `keylatch` inside the app do not hold the
system-extension install entitlement
(`codesign -d --entitlements - Keylatch.app/Contents/MacOS/keylatchd`).

The extension only adds to what process ancestry proves: it attributes a
detached child to the session it came from, and it never lowers a
classification. A process that began before the extension started is unknown to
it, and the broker falls back to process ancestry for that process.

### Environment secrets and variables: Windows

| Name | Kind | What it is |
|---|---|---|
| `AZURE_CLIENT_ID` | secret | Application (client) ID of the Entra app that signs |
| `AZURE_TENANT_ID` | secret | Entra tenant ID |
| `AZURE_SIGNING_ENDPOINT` | variable | Regional Artifact Signing endpoint |
| `AZURE_SIGNING_ACCOUNT` | variable | Artifact Signing account name |
| `AZURE_SIGNING_PROFILE` | variable | Certificate profile name |

The Entra app authenticates with a federated credential. Entra matches the
token subject exactly, and the subject of a tag push changes with every tag, so
bind the credential to the `desktop-signing` environment (subject
`repo:keylatch/keylatch:environment:desktop-signing`) rather than to a tag.

### Repository variables

| Name | What it does |
|---|---|
| `RELEASE_MACOS_SIGNED` | `true` signs and notarizes the macOS CLI binaries on every tag, requires the macOS app to be signed, and publishes it with final releases. Any other value publishes the macOS CLI unsigned, builds the macOS app without publishing it, and never reads the Apple values. |
| `RELEASE_WINDOWS_SIGNED` | `true` signs the Windows CLI binaries on every tag, and publishes the signed installer with final releases. Any other value publishes the Windows CLI unsigned, builds the installer without publishing it, and never reads the Azure values. |

The desktop apps ship only with final releases, not with `-alpha`, `-beta` or
`-rc` tags.

### Repository secrets: package managers

| Name | What it is |
|---|---|
| `PACKAGE_REPOS_TOKEN` | A keylatch org bot account's fine-grained token with Contents read and write on `keylatch/homebrew-tap` and `keylatch/scoop` only; it pushes `Formula/keylatch.rb` and `bucket/keylatch.json` |
| `WINGET_PR_TOKEN` | Optional. The same bot's token for opening pull requests to `microsoft/winget-pkgs` from its fork (public repositories, pull requests). Without it the winget manifests are validated and installed on a Windows runner and nothing is submitted |

### Built in

`GITHUB_TOKEN` is issued by GitHub for each run. Do not create it.

## What a missing value does

- A switch is on: every value for that platform is required. A missing value, a
  rejected notarization or a signature that does not verify fails the job, and
  the release does not publish. On macOS, `verify-darwin` also unpacks the
  published archives and checks them again. Nothing unsigned ships for that
  platform.
- A switch is off: the platform's signing values are not read. The CLI archive
  is published unsigned, the desktop app is built unsigned as a CI signal, and a
  failed desktop build does not block the CLI release.

The release's last check, `release-checks/verify-release-assets.sh`, compares
`published-assets.json` with the two switches, refuses an installer whose
switch is off, and, where the Windows switch is on, checks that the executables
carry an Authenticode signature.

The dry run (`release-signing-dry-run.yml`) never touches a release. A `ref` it
builds must be contained in `main`, because the signing values are released to
the dispatched ref only.

## Checking this page

The names above must match what the workflows read. From the repository root:

```bash
rg -o -N -I -r '$0' '(secrets|vars)\.[A-Z0-9_]+' .github/workflows/desktop-installers.yml .github/workflows/darwin-cli.yml .github/workflows/windows-cli.yml .github/workflows/release.yml | sort -u
```

Run it after a workflow change and update this page in the same pull request.

## Rotating

Replace the value in the `desktop-signing` environment (or the repository, for
the package manager tokens), then run the `Release signing dry run` for the
platform. Revoke the old credential at its
issuer afterwards. If a value may have leaked, revoke it first.
