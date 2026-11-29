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
| macOS app and `.dmg` | Apple Developer ID certificate, then notarized and stapled | Yes |
| Windows `.exe` installer | Azure Artifact Signing | Yes |
| Linux AppImage, `.deb`, `.rpm` | cosign only (no vendor signature) | No |

Keyless cosign signing uses the workflow's OIDC identity, so there is no signing
key to store. The Windows signing job logs in to Azure over OIDC as well; the
Azure values below only name the account to log in to.

## Where the values live

Signing values belong to the GitHub Environment `desktop-signing`, not to the
repository. A repository secret is readable from any branch that can run a
workflow; an environment secret is released only to refs the environment allows.
Limit `desktop-signing` to `v*` tags and, for signed dry runs, one protected
branch.

### Environment secrets: macOS

| Name | What it is |
|---|---|
| `APPLE_CERTIFICATE` | Developer ID Application certificate and key, a base64-encoded `.p12` |
| `APPLE_CERTIFICATE_PASSWORD` | Password of that `.p12` |
| `APPLE_SIGNING_IDENTITY` | The certificate's identity string, as `security find-identity` prints it |
| `APPLE_API_KEY_P8` | App Store Connect API key for notarization, a base64-encoded `.p8` |
| `APPLE_API_KEY_ID` | Key ID of that API key |
| `APPLE_API_ISSUER` | Issuer ID of the App Store Connect team |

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

### Repository variable

| Name | What it does |
|---|---|
| `DESKTOP_ARTIFACTS_PUBLISH` | Set to `true` to publish desktop installers with final releases. Any other value builds them as a CI signal and publishes nothing. |

### Repository secrets: package managers

| Name | What it is |
|---|---|
| `HOMEBREW_TAP_TOKEN` | Token that pushes the formula to the Homebrew tap |
| `SCOOP_BUCKET_TOKEN` | Token that pushes the manifest to the Scoop bucket |

### Built in

`GITHUB_TOKEN` is issued by GitHub for each run. Do not create it.

## What a missing value does

- `DESKTOP_ARTIFACTS_PUBLISH` is `true` and the tag is a final release (no `-`
  suffix): signing is required. A missing macOS or Windows value, or a signature
  or notarization that does not verify, fails the desktop job, and the release
  does not publish. Nothing unsigned ships.
- Otherwise, including every prerelease tag: missing values build unsigned
  macOS and Windows installers that stay CI artifacts. They are never attached
  to a release, and the CLI release is not blocked.

A dry run of the installer workflow (`workflow_dispatch`) never touches a
release. By default it uses no environment and builds unsigned. Set
`signing-environment` to `desktop-signing` on a ref that environment allows to
try signing.

## Checking this page

The names above must match what the workflows read. From the repository root:

```bash
rg -o -N -I -r '$0' '(secrets|vars)\.[A-Z0-9_]+' .github/workflows/desktop-installers.yml .github/workflows/release.yml | sort -u
```

Run it after a workflow change and update this page in the same pull request.

## Rotating

Replace the value in the `desktop-signing` environment (or the repository, for
the package manager tokens), then run the dry run with `signing-environment` set
to `desktop-signing` and `require-signing` on. Revoke the old credential at its
issuer afterwards. If a value may have leaked, revoke it first.
