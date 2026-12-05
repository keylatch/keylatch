#!/usr/bin/env bash
# Renders the Homebrew formula, the Scoop manifest and the winget manifests for
# a release from its checksums file.
# Usage: render-package-manifests.sh <tag> <checksums-file> <out-dir>
# Writes <out-dir>/keylatch.rb, <out-dir>/keylatch.json and
# <out-dir>/winget/Keylatch.Keylatch*.yaml (portable zip, x64 and arm64).
set -euo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

tag="${1:?usage: render-package-manifests.sh <tag> <checksums-file> <out-dir>}"
sums="${2:?usage: render-package-manifests.sh <tag> <checksums-file> <out-dir>}"
out="${3:?usage: render-package-manifests.sh <tag> <checksums-file> <out-dir>}"
require_tag "$tag"
[[ -f "$sums" ]] || die "checksums file not found: $sums"
version="${tag#v}"
base_url="https://github.com/keylatch/keylatch/releases/download/${tag}"
description="Zero-trust credential vault CLI for AI-assisted workflows"

sha_for() {
  local name="$1" sha
  sha=$(awk -v n="$name" '$2 == n { print $1 }' "$sums")
  [[ "$sha" =~ ^[0-9a-f]{64}$ ]] || die "$sums has no sha256 for $name"
  echo "$sha"
}

declare -A formula_url formula_sha
for platform in darwin_amd64 darwin_arm64 linux_amd64 linux_arm64; do
  archive="keylatch_${version}_${platform}.tar.gz"
  formula_url[$platform]="${base_url}/${archive}"
  formula_sha[$platform]=$(sha_for "$archive")
done
declare -A windows_url windows_sha
for arch in amd64 arm64; do
  archive="keylatch_${version}_windows_${arch}.zip"
  windows_url[$arch]="${base_url}/${archive}"
  windows_sha[$arch]=$(sha_for "$archive")
done

mkdir -p "$out"
cat >"$out/keylatch.rb" <<EOF
# typed: false
# frozen_string_literal: true

class Keylatch < Formula
  desc "${description}"
  homepage "https://github.com/keylatch/keylatch"
  version "${version}"
  license "Apache-2.0"

  on_macos do
    if Hardware::CPU.intel?
      url "${formula_url[darwin_amd64]}"
      sha256 "${formula_sha[darwin_amd64]}"
    end
    if Hardware::CPU.arm?
      url "${formula_url[darwin_arm64]}"
      sha256 "${formula_sha[darwin_arm64]}"
    end
  end

  on_linux do
    if Hardware::CPU.intel? && Hardware::CPU.is_64_bit?
      url "${formula_url[linux_amd64]}"
      sha256 "${formula_sha[linux_amd64]}"
    end
    if Hardware::CPU.arm? && Hardware::CPU.is_64_bit?
      url "${formula_url[linux_arm64]}"
      sha256 "${formula_sha[linux_arm64]}"
    end
  end

  def install
    bin.install "keylatch", "keylatchd", "docker-credential-keylatch"
  end

  test do
    system "#{bin}/keylatch", "--version"
  end
end
EOF

jq -n \
  --arg version "$version" \
  --arg url64 "${windows_url[amd64]}" \
  --arg hash64 "${windows_sha[amd64]}" \
  --arg urlarm "${windows_url[arm64]}" \
  --arg hasharm "${windows_sha[arm64]}" \
  --arg description "$description" \
  '["keylatch.exe", "keylatchd.exe", "docker-credential-keylatch.exe"] as $bin
  | {
    version: $version,
    architecture: {
      "64bit": {url: $url64, hash: $hash64},
      arm64: {url: $urlarm, hash: $hasharm}
    },
    bin: $bin,
    homepage: "https://github.com/keylatch/keylatch",
    license: "Apache-2.0",
    description: $description
  }' >"$out/keylatch.json"

# winget: a portable package (the release zip), published to
# microsoft/winget-pkgs as Keylatch.Keylatch. The three files follow the
# winget manifest schema 1.9.0.
winget_id="Keylatch.Keylatch"
mkdir -p "$out/winget"
cat >"$out/winget/${winget_id}.yaml" <<EOF
# yaml-language-server: \$schema=https://aka.ms/winget-manifest.version.1.9.0.schema.json
PackageIdentifier: ${winget_id}
PackageVersion: ${version}
DefaultLocale: en-US
ManifestType: version
ManifestVersion: 1.9.0
EOF
cat >"$out/winget/${winget_id}.installer.yaml" <<EOF
# yaml-language-server: \$schema=https://aka.ms/winget-manifest.installer.1.9.0.schema.json
PackageIdentifier: ${winget_id}
PackageVersion: ${version}
InstallerType: zip
NestedInstallerType: portable
NestedInstallerFiles:
  - RelativeFilePath: keylatch.exe
    PortableCommandAlias: keylatch
  - RelativeFilePath: keylatchd.exe
    PortableCommandAlias: keylatchd
  - RelativeFilePath: docker-credential-keylatch.exe
    PortableCommandAlias: docker-credential-keylatch
Installers:
  - Architecture: x64
    InstallerUrl: ${windows_url[amd64]}
    InstallerSha256: ${windows_sha[amd64]^^}
  - Architecture: arm64
    InstallerUrl: ${windows_url[arm64]}
    InstallerSha256: ${windows_sha[arm64]^^}
ManifestType: installer
ManifestVersion: 1.9.0
EOF
cat >"$out/winget/${winget_id}.locale.en-US.yaml" <<EOF
# yaml-language-server: \$schema=https://aka.ms/winget-manifest.defaultLocale.1.9.0.schema.json
PackageIdentifier: ${winget_id}
PackageVersion: ${version}
PackageLocale: en-US
Publisher: Michalicka Consulting s.r.o.
PublisherUrl: https://keylatch.dev
PackageName: Keylatch
PackageUrl: https://github.com/keylatch/keylatch
License: Apache-2.0
LicenseUrl: https://github.com/keylatch/keylatch/blob/${tag}/LICENSE
ShortDescription: ${description}
Moniker: keylatch
Tags:
  - credentials
  - secrets
  - cli
ReleaseNotesUrl: https://github.com/keylatch/keylatch/releases/tag/${tag}
ManifestType: defaultLocale
ManifestVersion: 1.9.0
EOF

echo "rendered Homebrew formula, Scoop manifest and winget manifests for $tag in $out"
