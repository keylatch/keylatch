---
title: Installation
description: Install the Keylatch CLI with Homebrew, Scoop, winget or a release package, run the gateway in Docker, or use the desktop app. Upgrade and uninstall.
---

# Installation

There are three ways to install Keylatch. Each ends at `keylatch setup`, the [onboarding guide](get-started/onboarding.md).

| Path | Use it for |
|------|------------|
| [CLI](#cli) | One machine and a terminal |
| [CLI with the Docker gateway](#cli-with-the-docker-gateway) | Servers, VMs, and agents in other containers |
| [Desktop app with the CLI](#desktop-app-with-the-cli) | A window for setup, connections, tokens and approvals |

On macOS, Keylatch needs macOS 13.0 or later. [Supported platforms](reference/support.md) lists what each platform supports, and [Known limitations](known-limitations.md) lists what it does not.

## CLI

### macOS and Linux: Homebrew

```bash
brew install keylatch/tap/keylatch
```

The formula installs `keylatch`, `keylatchd` and `docker-credential-keylatch`. Homebrew does not quarantine the download, so Gatekeeper does not block it.

To add the system broker on macOS, run `sudo keylatch setup broker`. Homebrew installs as your account, so the install copies `keylatch` and `keylatchd` into `/usr/local/libexec/keylatch` (and `keylatch` into `/usr/local/bin`), owned by root, and the broker runs those copies. After `brew upgrade`, run `sudo "$(brew --prefix)/bin/keylatch" broker upgrade` to replace them. On Linux, Homebrew cannot install the broker; use the deb or rpm package.

### Windows: Scoop or winget

```powershell
scoop bucket add keylatch https://github.com/keylatch/scoop
scoop install keylatch/keylatch
```

The `Keylatch.Keylatch` winget package is submitted to the winget catalog with the release candidate:

```powershell
winget install Keylatch.Keylatch
```

Microsoft reviews every winget version, and winget can reject an unsigned portable package. If `winget` does not find the package, use Scoop, or the release zip below. Both install the portable zip (x64 or arm64) and put the three programs on your `PATH`.

To add the system broker, run `keylatch setup broker` from an elevated prompt. Scoop installs where your account can write, so the install copies `keylatch.exe` and `keylatchd.exe` into `Keylatch` under Program Files, owned by the Administrators, and the services run those copies. After `scoop update`, run `keylatch broker upgrade` from an elevated prompt to replace them.

### Linux: packages and archives

The release has a `.deb` (Debian, Ubuntu), an `.rpm` (Fedora, RHEL and derivatives) and an archive for linux/amd64 and linux/arm64. The packages install the programs in `/usr/bin` together with the system broker's service files. `installers/install.sh` downloads the archive or package for your architecture, checks its SHA-256 against the release checksums, verifies the checksums file with cosign, and installs it. It supports Linux only, and needs `curl`, `tar`, `sha256sum` and `cosign`.

```bash
VERSION=X.Y.Z   # a published release, without the leading v
curl -fsSLO "https://raw.githubusercontent.com/keylatch/keylatch/v${VERSION}/installers/install.sh"
bash install.sh --version "${VERSION}" --prefix "$HOME/.local/bin"
bash install.sh --version "${VERSION}" --system
```

The first command installs the archive into `--prefix` with no root. `--system` installs the native package instead, with `apt-get`, `dnf` or `yum`, using `sudo` when you are not root. Fetch the installer from the same tag it installs. Pass `--skip-signature` only when you cannot install cosign: the checksum then proves integrity, not that the release pipeline built the file. There is no `latest` shortcut; pin a version.

### Release downloads

Download `keylatch_VERSION_OS_ARCH.tar.gz` (`.zip` on Windows) and `keylatch-VERSION_checksums.txt` from the [releases page](https://github.com/keylatch/keylatch/releases), check the hash, and unpack the programs onto your `PATH`:

```bash
VERSION=X.Y.Z
sha256sum --check --ignore-missing "keylatch-${VERSION}_checksums.txt"
tar -xzf "keylatch_${VERSION}_linux_amd64.tar.gz"
install -m 0755 keylatch keylatchd docker-credential-keylatch "$HOME/.local/bin/"
```

On macOS use `shasum -a 256 --check --ignore-missing` and the `darwin` archive (`arm64` or `amd64`). On Windows compare `(Get-FileHash keylatch.zip -Algorithm SHA256).Hash` with the line in the checksums file, then `Expand-Archive` the zip into a folder on your `PATH`. [Verifying releases](verifying-releases.md) covers the cosign signature and the SLSA provenance, and is the way to establish where a build came from.

### Unsigned builds

The macOS and Windows CLI builds are not code-signed unless the release's `published-assets.json` says so. Their integrity and origin rest on the cosign signature and the provenance.

- **macOS:** Homebrew does not quarantine. If macOS blocks a download you made yourself, verify it with cosign, then clear the flag: `xattr -dr com.apple.quarantine ./keylatch`. After you upgrade an unsigned build, the Keychain asks again for access to Keylatch's items; `keylatch doctor --fix` clears it.
- **Windows:** SmartScreen shows no publisher: choose **More info**, then **Run anyway**, after you have verified the download. Smart App Control can block an unsigned binary outright; `keylatch doctor` reports it.

### Verify the installation

```bash
keylatch --version
keylatch doctor
```

## CLI with the Docker gateway

The image `ghcr.io/keylatch/keylatch` runs the gateway for linux/amd64 and linux/arm64 against the Bitwarden or 1Password vault you already use. On macOS and Windows it runs through Docker Desktop. Agents in other containers or VMs call it with short-lived session tokens. Pin a release tag rather than `latest`.

The compose recipe, vault login from a secret file, token issuance, the health check, tags and upgrades are in [Run the gateway in Docker](guides/docker.md).

## Desktop app with the CLI

The desktop app bundles the CLI and installs it on your `PATH` from its finish page. This release publishes the Linux AppImage, `.deb` and `.rpm`. The macOS and Windows installers are published only when they are code-signed, and `published-assets.json` on the release lists what was published. See [Desktop app](desktop-app.md) for installation, the CLI install button and what the app does.

## Upgrade

| Installed with | Upgrade |
|---|---|
| Homebrew | `brew upgrade keylatch` |
| Scoop | `scoop update keylatch` |
| winget | `winget upgrade Keylatch.Keylatch` |
| `.deb`, `.rpm`, `install.sh --system` | Install the new package |
| Archive | Run `install.sh` again, or unpack the new archive over the old programs |
| Docker | Change the pinned tag and run `docker compose up -d` ([Tags and upgrades](guides/docker.md#tags-and-upgrades)) |

If you installed the [system broker](guides/broker.md), upgrade it to match the CLI as soon as you upgrade the programs:

```bash
sudo keylatch broker upgrade
```

A CLI that talks to an older broker sends requests the broker does not know, and says so with both versions. The upgrade rewrites the service files, keeps the keys, secrets and audit log, and restarts the broker. See [Compatibility](compatibility.md).

## Uninstall

Remove the broker first if you installed it, then the programs:

```bash
sudo keylatch broker uninstall --export   # optional: copy the broker's secrets back into your account first
sudo keylatch broker uninstall --purge
```

`--purge` removes the broker's service, account, state, sandbox helper and sockets, asks for confirmation on a terminal and refuses without one; `--purge --yes` skips the question in a script. The secrets the broker held are gone with it, so export them first or keep a [backup](backup.md) of the configuration and your vault as the source. Then remove the programs: `brew uninstall keylatch`, `scoop uninstall keylatch`, `sudo apt remove keylatch`, `sudo dnf remove keylatch`, or delete the files you unpacked. Keylatch's own configuration stays in its configuration directory (`keylatch doctor --paths` prints it); delete it to remove everything Keylatch stored. Your secrets stay in your vault.

## An older Keylatch is installed

If an older Keylatch is installed through Homebrew, Scoop or winget, uninstall it first, including its broker if you installed one, then install this release and run `keylatch setup`. The package managers do not upgrade it in place. [Installing over an earlier 0.9 install](verifying-releases.md#installing-over-an-earlier-09-install) has the steps, and [Verifying releases](verifying-releases.md) says how to check what you download.
