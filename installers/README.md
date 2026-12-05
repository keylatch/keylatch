# Installers

Installation methods for Keylatch. [docs/installation.md](../docs/installation.md) is the
user guide; this page says where each method comes from.

## Linux release install

`install.sh --version X.Y.Z [--prefix DIR] [--system]` downloads a published release, checks
its SHA-256 and the cosign signature of the checksums file, and installs `keylatch`,
`keylatchd` and `docker-credential-keylatch`. By default it unpacks the archive into
`--prefix`; `--system` installs the `.deb` (apt-get) or `.rpm` (dnf, yum) instead.
`install.test.sh` exercises both against a local fake release, a fake cosign and fake
package managers. `.github/workflows/install-smoke.yml` installs every published release on
Ubuntu (archive and deb) and Fedora (rpm).

## Homebrew (macOS, Linux)

```bash
brew install keylatch/tap/keylatch
```

The formula lives in `Formula/keylatch.rb` of `keylatch/homebrew-tap`. The release pipeline
renders it with `release-checks/render-package-manifests.sh` and pushes it
(`.github/workflows/publish-packages.yml`) for every stable release.

## Scoop (Windows)

```powershell
scoop bucket add keylatch https://github.com/keylatch/scoop
scoop install keylatch/keylatch
```

The manifest lives in `bucket/keylatch.json` of `keylatch/scoop`, rendered and pushed the same
way. It covers x64 and arm64.

## winget (Windows)

```powershell
winget install Keylatch.Keylatch
```

The same render step writes the winget manifests (a portable package from the release zip,
x64 and arm64). The publish workflow validates them and installs them on a Windows runner,
then opens a pull request to `microsoft/winget-pkgs`, which Microsoft reviews before the
version appears in the catalog.

## Docker

```bash
docker pull ghcr.io/keylatch/keylatch:latest
```

The image is published to the GitHub Container Registry on each tagged release.

## deb / rpm

Each release carries `keylatch_<version>_linux_<arch>.deb` and `.rpm` packages, signed and
covered by provenance like the archives. `install.sh --system` picks and verifies the right
one.
