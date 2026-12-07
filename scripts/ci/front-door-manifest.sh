#!/usr/bin/env bash
# Writes front-door.json: every install command and download name the release
# publishes, so a site that shows them can check its copy against the release.
# Each value is read from the file that defines it:
#   .goreleaser.yml                        project home, image, platforms, deb/rpm names
#   publish-packages.yml and
#   release-checks/push-package-manifest.sh  tap and bucket repositories, formula and app
#   release-checks/render-package-manifests.sh  winget id
#   release.yml                            image tags
#   desktop-installers.yml, tauri.conf.json  desktop installer names
#   published-assets.json                  which desktop installers are published
# Usage: front-door-manifest.sh <tag> <published-assets.json> [out-file]
# Env:   FRONT_DOOR_ROOT  repository root to read (default: this repository)
set -euo pipefail

usage="usage: front-door-manifest.sh <tag> <published-assets.json> [out-file]"
tag="${1:?$usage}"
published="${2:?$usage}"
out="${3:-front-door.json}"
root="${FRONT_DOOR_ROOT:-$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)}"
# shellcheck source=release-checks/lib.sh
. "$root/release-checks/lib.sh"
require_tag "$tag"
[[ -f "$published" ]] || die "published-assets file not found: $published"
version="${tag#v}"

goreleaser="$root/.goreleaser.yml"
publish_wf="$root/.github/workflows/publish-packages.yml"
release_wf="$root/.github/workflows/release.yml"
desktop_wf="$root/.github/workflows/desktop-installers.yml"
render="$root/release-checks/render-package-manifests.sh"
tauri="$root/src-tauri/tauri.conf.json"
for f in "$goreleaser" "$publish_wf" "$release_wf" "$desktop_wf" "$render" "$tauri" "$root/installers/install.sh"; do
  [[ -f "$f" ]] || die "missing source file: $f"
done

# push_target <repo-name-in-owner/repo-form> prints "<owner/repo> <path-in-repo>"
# from the push-package-manifest.sh calls in the publish workflow.
push_target() {
  sed -n 's/.*push-package-manifest\.sh \([^ ]*\) \([^ ]*\) .*/\1 \2/p' "$publish_wf" | { grep -E "$1" || true; } | head -1
}

home=$(sed -n 's|^    homepage: https://github.com/\(.*\)$|\1|p' "$goreleaser" | head -1)
[[ "$home" =~ ^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$ ]] || die "no project homepage in .goreleaser.yml"

tap_repo="" formula_path=""
read -r tap_repo formula_path <<<"$(push_target '/homebrew-')"
[[ -n "$tap_repo" && -n "$formula_path" ]] || die "no Homebrew tap push in publish-packages.yml"
tap="${tap_repo%%/*}/${tap_repo#*/homebrew-}"
formula=$(basename "$formula_path" .rb)

bucket_repo="" app_path=""
read -r bucket_repo app_path <<<"$(push_target '/scoop')"
[[ -n "$bucket_repo" && -n "$app_path" ]] || die "no Scoop bucket push in publish-packages.yml"
app=$(basename "$app_path" .json)
bucket="${bucket_repo%%/*}"

winget_id=$(sed -n 's/^winget_id="\(.*\)"$/\1/p' "$render" | head -1)
[[ -n "$winget_id" ]] || die "no winget id in render-package-manifests.sh"

image=$(sed -n 's|^ *- \(ghcr\.io/[^:]*\):.*|\1|p' "$goreleaser" | sort -u)
[[ "$(wc -l <<<"$image")" == 1 && -n "$image" ]] || die "expected one image in .goreleaser.yml"
platforms=$(sed -n 's|^ *- --platform=\(.*\)$|\1|p' "$goreleaser" | sort -u | jq -R . | jq -sc .)
[[ "$platforms" != "[]" ]] || die "no image platforms in .goreleaser.yml"
# The version tag always; :latest only for a final release (release.yml).
# The guard is the same hyphen test as is_prerelease in release-checks/lib.sh.
grep -qF "[[ \"\$GITHUB_REF_NAME\" == *-* ]] || refs=\"\${refs} ${image}:latest\"" "$release_wf" \
  || die "release.yml does not create ${image}:latest for final releases only"
tags=$(jq -nc --arg v "$version" --arg pre "$(is_prerelease "$tag" && echo yes || echo no)" \
  '[$v] + (if $pre == "yes" then [] else ["latest"] end)')

# Linux CLI packages: file_name_template over the formats and the linux arches.
nfpms=$(awk '/^nfpms:/ { inb = 1; next } /^[a-z]/ { inb = 0 } inb' "$goreleaser")
template=$(sed -n 's|^    file_name_template: "\(.*\)"$|\1|p' <<<"$nfpms" | head -1)
formats=$(sed -n 's|^    formats: \[\(deb\), *\(rpm\)\]$|\1 \2|p' <<<"$nfpms" | head -1)
[[ -n "$template" && -n "$formats" ]] || die "no deb/rpm package settings in .goreleaser.yml"
build=$(awk '/^  - id: keylatch$/ { inb = 1; next } /^  - id:/ { inb = 0 } /^[a-z]/ { inb = 0 } inb' "$goreleaser")
grep -qE '^    goos: \[.*\blinux\b' <<<"$build" || die "the keylatch build in .goreleaser.yml has no linux goos"
linux_arches=$(sed -n 's/^    goarch: \[\(.*\)\]$/\1/p' <<<"$build" | tr ',' ' ' | head -1)
[[ -n "${linux_arches// /}" ]] || die "the keylatch build in .goreleaser.yml has no goarch"
pkg_name() {
  local n="${template//\{\{ .Version \}\}/$version}"
  n="${n//\{\{ .Arch \}\}/$2}"
  echo "${n//\{\{ .ConventionalExtension \}\}/.$1}"
}
packages='{}'
for fmt in $formats; do
  names=$(for arch in $linux_arches; do pkg_name "$fmt" "$arch"; done | jq -R . | jq -sc .)
  packages=$(jq -c --arg k "$fmt" --argjson v "$names" '. + {($k): $v}' <<<"$packages")
done

# Desktop installers: the stem is the Tauri product name; the macOS suffix is
# read from the desktop workflow, the others are the Tauri bundler defaults.
product=$(jq -er '.productName // empty' "$tauri") || true
[[ -n "$product" ]] || die "no productName in tauri.conf.json"
# shellcheck disable=SC2016
dmg_suffix=$(sed -n 's/.*Keylatch_\${VERSION#v}\(_universal\.dmg\).*/\1/p' "$desktop_wf" | head -1)
[[ -n "$dmg_suffix" ]] || die "no .dmg name in desktop-installers.yml"
base_url="https://github.com/${home}/releases/download/${tag}"
desktop=$(jq -c --arg p "$product" --arg v "$version" --arg base "$base_url" --arg dmg "$dmg_suffix" '
  def asset($os; $name): select(any(.[]; .platform == $os and .artefact == "desktop" and .published)) | {platform: $os, name: $name, url: ($base + "/" + $name)};
  . as $all
  | [ ($all | asset("darwin"; "\($p)_\($v)\($dmg)")),
      ($all | asset("windows"; "\($p)_\($v)_x64-setup.exe")),
      ($all | asset("linux"; "\($p)_\($v)_amd64.AppImage")),
      ($all | asset("linux"; "\($p)_\($v)_amd64.deb")),
      ($all | asset("linux"; "\($p)-\($v)-1.x86_64.rpm")) ]' "$published")

mkdir -p "$(dirname "$out")"
jq -n \
  --arg tag "$tag" --arg version "$version" \
  --arg tap "$tap" --arg tap_repo "$tap_repo" --arg formula "$formula" \
  --arg bucket "$bucket" --arg bucket_repo "$bucket_repo" --arg app "$app" \
  --arg winget "$winget_id" --arg image "$image" \
  --argjson tags "$tags" --argjson platforms "$platforms" \
  --argjson desktop "$desktop" --argjson packages "$packages" \
  --arg script_url "https://raw.githubusercontent.com/${home}/${tag}/installers/install.sh" '
  {
    schema: 1,
    tag: $tag,
    version: $version,
    homebrew: {tap: $tap, repo: $tap_repo, formula: $formula,
      install: "brew install \($tap)/\($formula)"},
    scoop: {bucket: $bucket, repo: $bucket_repo, app: $app,
      add: "scoop bucket add \($bucket) https://github.com/\($bucket_repo)",
      install: "scoop install \($bucket)/\($app)"},
    winget: {id: $winget, install: "winget install \($winget)"},
    docker: {image: $image, tags: $tags, platforms: $platforms,
      pull: "docker pull \($image):\($tags[-1])"},
    desktop: $desktop,
    installScript: {url: $script_url},
    packages: $packages
  }' >"$out"
echo "front-door: wrote $out for $tag"
