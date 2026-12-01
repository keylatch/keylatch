---
title: Installation
description: Install Keylatch as a container with the CLI, as the CLI alone, or as the desktop app.
---

# Installation

Your secrets stay in the vault you already use, such as 1Password or Bitwarden, and keylatch routes your agents through its local gateway to vault references, so agents and the processes they run get short-lived session tokens, never your keys. [What keylatch keeps](what-keylatch-keeps.md) lists what keylatch itself stores.

There are three install paths. [Which setup do I need?](which-setup.md) helps you choose, and the [quickstart](quickstart.md) walks each one to an agent holding a session token.

| Path | Install | Then |
|------|---------|------|
| Container + CLI | Pull the image and use the compose recipe | [Container + CLI](docker.md) |
| CLI only | Homebrew, Scoop, a release download or `go install` | [Quickstart](quickstart.md#cli-only) |
| App | A desktop installer from the releases page | [Desktop app](desktop-app.md) |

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
tags and upgrades are in [Container + CLI](docker.md).

## CLI only

### macOS — Homebrew

```bash
brew install keylatch/tap/keylatch
```

### Windows — Scoop

```powershell
scoop bucket add keylatch https://github.com/keylatch/scoop
scoop install keylatch
```

### Linux — install from a release

`installers/install.sh` downloads the archive for your architecture from a published
release, checks its SHA-256 against the release checksums file, verifies that file with
cosign (keyless, GitHub OIDC), and installs `keylatch` and `keylatchd` into a directory you
choose. It needs `curl`, `tar`, `sha256sum` and `cosign`.

```bash
VERSION=X.Y.Z   # a published release, without the leading v
curl -fsSLO "https://raw.githubusercontent.com/keylatch/keylatch/v${VERSION}/installers/install.sh"
bash install.sh --version "${VERSION}" --prefix "$HOME/.local/bin"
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
install -m 0755 keylatch keylatchd "$HOME/.local/bin/"
```

Use `arm64` for ARM hosts. [Verifying releases](verifying-releases.md) covers the cosign
and provenance checks.

### Pre-releases

Homebrew and Scoop carry stable releases only. A pre-release (a tag such as `v0.1.0-rc.1`) is
published as a GitHub release download, so install it from there with its exact version.

- **Linux**: use `install.sh` as described above, for example `--version 0.1.0-rc.1`.
- **macOS**: `install.sh` supports Linux only. Use the manual tarball steps above with the
  `darwin` archive (`keylatch_${VERSION}_darwin_arm64.tar.gz`, or `amd64` on Intel Macs), and
  check it against the checksums file with `shasum -a 256 --check --ignore-missing`.
- **Windows**: there is no installer script. Download the `windows` zip and the checksums
  file from the release, verify the checksum, then unpack it somewhere on your `PATH`.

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

v0.9.7 shipped without signatures, SBOMs or provenance; see the [advisory](security/advisory-v0.9.7-unsigned-release.md) and [Verifying releases](verifying-releases.md). The CLI is not OS code-signed: install through Homebrew or Scoop, or for a raw macOS download run `xattr -dr com.apple.quarantine ./keylatch`.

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

Download the installer for macOS (`.dmg`), Windows (`-setup.exe`) or Linux (`.AppImage`, `.deb`, `.rpm`) from the [releases page](https://github.com/keylatch/keylatch/releases) and verify it as described in [Desktop app](desktop-app.md#install). The app and the CLI share the same configuration and vault; installing the app does not install the `keylatch` command. Until a release lists the installers, `keylatch ui` serves the same UI in your browser.
