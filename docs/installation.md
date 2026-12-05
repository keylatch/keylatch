---
title: Installation
description: Install Keylatch as a container with the CLI, as the CLI alone, or as the browser UI.
---

# Installation

Your secrets stay in the vault you already use, such as 1Password or Bitwarden, and keylatch routes your agents through its local gateway to vault references, so agents and the processes they run get short-lived session tokens, never your keys. [What keylatch keeps](what-keylatch-keeps.md) lists what keylatch itself stores.

There are three install paths. [Which setup do I need?](which-setup.md) helps you choose, and the [quickstart](quickstart.md) walks each one to an agent holding a session token.

| Path | Install | Then |
|------|---------|------|
| Container + CLI | Pull the image and use the compose recipe | [Container + CLI](guides/docker.md) |
| CLI only | Homebrew, Scoop, a release download or `go install` | [Quickstart](quickstart.md#cli-only) |
| App | The CLI, then `keylatch ui` | [Quickstart](quickstart.md#app) |

## Container + CLI

The image runs the keylatch gateway against the Bitwarden or 1Password vault you already use,
with no secret store of its own. Agents in other containers or VMs get short-lived session
tokens from it. It bundles the Bitwarden CLI; 1Password users add `op` with a two-line
Dockerfile.

```bash
docker pull ghcr.io/keylatch/keylatch:latest
```

The image runs as UID 65532 (distroless, no shell), keeps configuration and keylatch's own keys
on a volume at `/home/nonroot/.keylatch`, and starts `gateway up` by default. Pin a release tag
rather than `latest`. The compose recipe, setup through `docker compose exec`, token issuance,
tags and upgrades are in [Container + CLI](guides/docker.md).

## CLI only

### macOS and Linux — Homebrew

```bash
brew install keylatch/tap/keylatch
```

The formula installs `keylatch`, `keylatchd` and `docker-credential-keylatch`.

To add the system broker on macOS, run `sudo keylatch setup broker`. Homebrew installs as your account, so the install copies `keylatch` and `keylatchd` into `/usr/local/libexec/keylatch` (and `keylatch` into `/usr/local/bin`), owned by root, and the broker runs those copies. After `brew upgrade`, run `sudo "$(brew --prefix)/bin/keylatch" broker upgrade` to replace them. On Linux, Homebrew cannot install the broker; use the deb or rpm package.

### Windows — Scoop or winget

```powershell
scoop bucket add keylatch https://github.com/keylatch/scoop
scoop install keylatch/keylatch
```

or, once the package is listed in the winget catalog:

```powershell
winget install Keylatch.Keylatch
```

To add the system broker, run `keylatch setup broker` from an elevated prompt. Scoop installs where your account can write, so the install copies `keylatch.exe` and `keylatchd.exe` into `Keylatch` under Program Files, owned by the Administrators, and the services run those copies. After `scoop update`, run `keylatch broker upgrade` from an elevated prompt to replace them.

Both install the portable release zip (x64 or arm64) and put `keylatch`, `keylatchd` and
`docker-credential-keylatch` on your `PATH`. Each new winget version is a pull request
Microsoft reviews, so winget can trail a release by a few days; Scoop and the release zip
are current as soon as a release is published.

### Linux — install from a release

`installers/install.sh` downloads the archive for your architecture from a published
release, checks its SHA-256 against the release checksums file, verifies that file with
cosign (keyless, GitHub OIDC), and installs `keylatch`, `keylatchd` and
`docker-credential-keylatch` into a directory you choose. It needs `curl`, `tar`,
`sha256sum` and `cosign`.

```bash
VERSION=X.Y.Z   # a published release, without the leading v
curl -fsSLO "https://raw.githubusercontent.com/keylatch/keylatch/v${VERSION}/installers/install.sh"
bash install.sh --version "${VERSION}" --prefix "$HOME/.local/bin"
```

`--system` installs the native package instead, after the same checks: the `.deb` with
`apt-get` (Debian, Ubuntu) or the `.rpm` with `dnf` or `yum` (Fedora, RHEL and
derivatives). It needs root, uses `sudo` when you are not root, puts the binaries in
`/usr/bin` and adds the system broker's service files.

```bash
bash install.sh --version "${VERSION}" --system
```

Fetch the installer from the same tag it installs. Pass `--skip-signature` only if you
cannot install cosign: the checksum then proves integrity but not that the release
pipeline built the archive. Releases are published as drafts and only become visible once
every signature and the provenance are attached, so there is no `latest` shortcut; pin a
version.

#### Manual tarball

```bash
VERSION=X.Y.Z
curl -fsSLO "https://github.com/keylatch/keylatch/releases/download/v${VERSION}/keylatch_${VERSION}_linux_amd64.tar.gz"
curl -fsSLO "https://github.com/keylatch/keylatch/releases/download/v${VERSION}/keylatch-${VERSION}_checksums.txt"
sha256sum --check --ignore-missing "keylatch-${VERSION}_checksums.txt"
tar -xzf "keylatch_${VERSION}_linux_amd64.tar.gz"
install -m 0755 keylatch keylatchd docker-credential-keylatch "$HOME/.local/bin/"
```

Use `arm64` for ARM hosts. [Verifying releases](verifying-releases.md) covers the cosign
and provenance checks.

### Pre-releases

Homebrew and Scoop carry stable releases only; winget also receives release candidates
(`-rc` tags), once Microsoft has reviewed each one. A pre-release (a tag such as `v0.1.0-rc.1`) is
published as a GitHub release download, so install it from there with its exact version.

- **Linux**: use `install.sh` as described above, for example `--version 0.1.0-rc.1`.
- **macOS**: `install.sh` supports Linux only. Use the manual tarball steps above with the
  `darwin` archive (`keylatch_${VERSION}_darwin_arm64.tar.gz`, or `amd64` on Intel Macs), and
  check it against the checksums file with `shasum -a 256 --check --ignore-missing`.
- **Windows**: there is no installer script. Download the `windows` zip and the checksums
  file from the release (`amd64`, or `arm64` on Windows on Arm), verify the checksum, then
  unpack it somewhere on your `PATH`.

```powershell
$Version = "X.Y.Z-rc.N"
$Base = "https://github.com/keylatch/keylatch/releases/download/v$Version"
Invoke-WebRequest "$Base/keylatch_${Version}_windows_amd64.zip" -OutFile keylatch.zip
Invoke-WebRequest "$Base/keylatch-${Version}_checksums.txt" -OutFile checksums.txt
(Get-FileHash keylatch.zip -Algorithm SHA256).Hash.ToLower()
Select-String "keylatch_${Version}_windows_amd64.zip" checksums.txt   # the two hashes must match
Expand-Archive keylatch.zip -DestinationPath "$HOME\keylatch\bin"
```

[Verifying releases](verifying-releases.md) covers the cosign and provenance checks.

### Binary download and checks

Download `keylatch_VERSION_OS_ARCH.tar.gz` (`.zip` on Windows) from the [releases page](https://github.com/keylatch/keylatch/releases) and verify it against `keylatch-VERSION_checksums.txt`:

```bash
VERSION=0.1.0
sha256sum --check --ignore-missing "keylatch-${VERSION}_checksums.txt"
```

Verify the checksums file with cosign (keyless signing through GitHub Actions OIDC):

```bash
VERSION=0.1.0
cosign verify-blob \
  --certificate-identity-regexp '^https://github\.com/keylatch/keylatch/\.github/workflows/(release\.yml@refs/tags/v[0-9]+\.[0-9]+\.[0-9]+(-(alpha|beta|rc)\.[0-9]+)?|attest-release\.yml@refs/heads/main)$' \
  --certificate-oidc-issuer 'https://token.actions.githubusercontent.com' \
  --certificate "keylatch-${VERSION}_checksums.txt.pem" \
  --signature "keylatch-${VERSION}_checksums.txt.sig" \
  "keylatch-${VERSION}_checksums.txt"
```

v0.9.7 shipped without signatures, SBOMs or provenance; see the [advisory](security/advisory-v0.9.7-unsigned-release.md) and [Verifying releases](verifying-releases.md). The macOS and Windows CLI builds are not OS code-signed unless the release's `published-assets.json` says so; an unsigned build shows no publisher, and their integrity and origin rest on the cosign signature and SLSA provenance, which [Verifying releases](verifying-releases.md) walks through. Install through Homebrew or Scoop, which do not quarantine the download. If macOS blocks a raw download after you have verified it with cosign, `xattr -dr com.apple.quarantine ./keylatch` clears the quarantine flag for that file. A release whose CLI is signed says so in `published-assets.json`.

### Build from source

```bash
go install github.com/keylatch/keylatch/cmd/keylatch@latest
```

A `go install` build has no embedded browser UI (`keylatch ui` serves a placeholder page) and takes its version from the Go build information. Release builds embed the UI and the tag version.

### Verify the installation

```bash
keylatch --version
```

Next: [Quickstart](quickstart.md#cli-only).

## App

The App path is the browser UI: install the CLI as above, then run `keylatch ui` to open it against the same gateway. The desktop app shares the configuration and vault of the CLI; see [Desktop app](desktop-app.md).
