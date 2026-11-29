---
title: Installation
description: Install Keylatch on macOS, Windows, Linux, or via Docker.
---

# Installation

## macOS — Homebrew

```bash
brew install keylatch/tap/keylatch
```

## Windows — Scoop

```powershell
scoop bucket add keylatch https://github.com/keylatch/scoop
scoop install keylatch
```

## Linux — install from a release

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

### Manual tarball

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

## Docker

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

## Verify the installation

```bash
keylatch version
```

(`keylatch --version` prints the identical string.)

Expected output (version will vary):

```
keylatch 0.1.0 (abc1234) built 2025-01-01T00:00:00Z
```

## Next step

Run the setup wizard:

```bash
keylatch setup
```

Then open the browser UI to connect your first credential provider:

```bash
keylatch ui
```
