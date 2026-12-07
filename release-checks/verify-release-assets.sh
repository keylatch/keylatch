#!/usr/bin/env bash
# Fails unless a release directory holds every CLI archive, the checksums
# file, both SBOMs and SLSA provenance, with a valid keyless cosign signature
# on each signed file.
# Usage: verify-release-assets.sh [--presence-only] [--require-desktop] <dir> <tag>
#   --presence-only    check completeness and checksums without cosign or
#                      slsa-verifier (local dry runs)
#   --require-desktop  also require every desktop installer (.dmg, -setup.exe,
#                      .AppImage, .deb, .rpm), the desktop checksums file, and
#                      provenance covering each installer
#   --require-front-door  require front-door.json (signed like the archives)
#   --require-published-assets
#                      require published-assets.json (signed like the archives)
#                      and apply it: it must match the two switches, a gated
#                      installer whose switch is off must be absent, and where a
#                      switch is on the Windows executables must carry an
#                      Authenticode signature (the macOS signatures are checked
#                      by verify-darwin-signing.sh on a macOS runner)
#   --require-packages require the Linux .deb and .rpm packages even when the
#                      checksums file does not list them; without the flag they
#                      are required only when it does
# Env:   RELEASE_MACOS_SIGNED, RELEASE_WINDOWS_SIGNED  the switches; "true" is on.
#                           Unset, they are read from published-assets.json
set -euo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

presence_only=0
require_desktop=0
require_packages=0
require_pa=0
require_ff=0
while [[ "${1:-}" == --* ]]; do
  case "$1" in
    --presence-only) presence_only=1 ;;
    --require-desktop) require_desktop=1 ;;
    --require-packages) require_packages=1 ;;
    --require-published-assets) require_pa=1 ;;
    --require-front-door) require_ff=1 ;;
    *) die "unknown flag: $1" ;;
  esac
  shift
done
usage="usage: verify-release-assets.sh [--presence-only] [--require-desktop] [--require-packages] [--require-published-assets] [--require-front-door] <dir> <tag>"
dir="${1:?$usage}"
tag="${2:?$usage}"
require_tag "$tag"
[[ -d "$dir" ]] || die "not a directory: $dir"
version="${tag#v}"

archives=()
for platform in "${RELEASE_PLATFORMS[@]}"; do
  ext=tar.gz
  [[ "$platform" == windows_* ]] && ext=zip
  archives+=("keylatch_${version}_${platform}.${ext}")
done
checksums="keylatch-${version}_checksums.txt"
# The Linux .deb and .rpm packages are signed and covered by provenance like
# the archives. A checksums file that lists them makes all four required.
if ((require_packages)) || { [[ -f "$dir/$checksums" ]] && grep -qE "  keylatch_${version//./\\.}_linux_(amd64|arm64)\\.(deb|rpm)\$" "$dir/$checksums"; }; then
  for arch in amd64 arm64; do
    for ext in deb rpm; do
      archives+=("keylatch_${version}_linux_${arch}.${ext}")
    done
  done
fi
# The conformance test build is signed and checksummed like the CLI archives
# but is not part of the SLSA subject set checked below.
testendpoint="keylatch-testendpoint_${version}_linux_amd64.tar.gz"
signed=("${archives[@]}" "$testendpoint" "$checksums" "keylatch-${tag}.cdx.json" "keylatch-${tag}.spdx.json")
provenance="keylatch-${tag}-provenance.intoto.jsonl"

shopt -s nullglob
[[ -f "$dir/keylatch-${tag}.json" ]] && signed+=("keylatch-${tag}.json")

# published-assets.json says which desktop installers the release publishes.
# It must equal what the two switches render, and an installer whose platform
# is not published must not be in the directory.
pa="$dir/published-assets.json"
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
declare -A desktop_published=([dmg]=1 [exe]=1 [linux]=1)
mac_signed=false
win_signed=false
have_pa=0
missing=()
if [[ -f "$pa" ]]; then
  have_pa=1
  mac_signed="${RELEASE_MACOS_SIGNED:-$(jq -r '.[] | select(.platform == "darwin" and .artefact == "cli") | .signed' "$pa")}"
  win_signed="${RELEASE_WINDOWS_SIGNED:-$(jq -r '.[] | select(.platform == "windows" and .artefact == "cli") | .signed' "$pa")}"
  [[ "$(jq -cS . "$pa")" == "$("$here/../scripts/release/published-assets.sh" "$tag" "$mac_signed" "$win_signed" | jq -cS .)" ]] \
    || die "published-assets.json does not match the signing switches (macOS=$mac_signed, Windows=$win_signed)"
  for kind in dmg:darwin exe:windows linux:linux; do
    [[ "$(jq -r --arg p "${kind#*:}" '.[] | select(.platform == $p and .artefact == "desktop") | .published' "$pa")" == true ]] \
      || desktop_published[${kind%%:*}]=0
  done
  signed+=("published-assets.json")
elif ((require_pa)); then
  missing+=("published-assets.json")
fi

# front-door.json is the machine-readable list of install commands; when present
# it is signed like the archives, and --require-front-door requires it.
if [[ -f "$dir/front-door.json" ]] || ((require_ff)); then
  signed+=("front-door.json")
fi

# Desktop installers: any present must be signed, listed in the desktop
# checksums and covered by provenance; --require-desktop (or a published
# platform in published-assets.json) requires each kind.
installers=()
for kind in '*.dmg:dmg' '*-setup.exe:exe' '*.AppImage:linux' '*.deb:linux' '*.rpm:linux'; do
  found=0
  pattern="${kind%:*}"
  for f in "$dir"/$pattern; do
    [[ "${f#"$dir"/}" == keylatch_*_linux_* ]] && continue # CLI package, checked as an archive
    if ((have_pa)) && [[ "${desktop_published[${kind#*:}]}" == 0 ]]; then
      die "${f#"$dir"/} is an installer whose platform is not published (its signing switch is off or the tag is a prerelease)"
    fi
    installers+=("${f#"$dir"/}")
    found=1
  done
  if ((have_pa)); then
    ((found || desktop_published[${kind#*:}] == 0)) || missing+=("desktop installer $pattern")
  else
    ((found || !require_desktop)) || missing+=("desktop installer $pattern")
  fi
done
desktop_sums="keylatch-desktop-${version}_checksums.txt"
if ((${#installers[@]} > 0 || require_desktop)); then
  signed+=("${installers[@]}" "$desktop_sums")
fi

for f in "${signed[@]}"; do
  for want in "$f" "$f.sig" "$f.pem"; do
    [[ -f "$dir/$want" ]] || missing+=("$want")
  done
done
[[ -f "$dir/$provenance" ]] || missing+=("$provenance")
if ((${#missing[@]} > 0)); then
  printf 'missing: %s\n' "${missing[@]}" >&2
  die "release $tag is incomplete (${#missing[@]} missing files)"
fi

for a in "${archives[@]}" "$testendpoint"; do
  grep -qE "^[0-9a-f]{64}  ${a//./\\.}\$" "$dir/$checksums" || die "$checksums does not list $a"
done
(cd "$dir" && sha256sum --quiet --strict -c "$checksums") || die "checksum mismatch in $dir"
for i in "${installers[@]}"; do
  grep -qE "^[0-9a-f]{64}  ${i//./\\.}\$" "$dir/$desktop_sums" || die "$desktop_sums does not list $i"
done
if ((${#installers[@]} > 0)); then
  (cd "$dir" && sha256sum --quiet --strict -c "$desktop_sums") || die "desktop checksum mismatch in $dir"
fi

# Where a Windows switch is on, the executables must carry an Authenticode
# signature: in the CLI archive and in the installer.
if [[ "$win_signed" == true ]]; then
  tmp="$(mktemp -d)"
  trap 'rm -rf "$tmp"' EXIT
  for arch in amd64 arm64; do
    zip="$dir/keylatch_${version}_windows_${arch}.zip"
    for exe in keylatch.exe keylatchd.exe docker-credential-keylatch.exe; do
      unzip -p "$zip" "$exe" >"$tmp/$exe" 2>/dev/null || die "$zip does not contain $exe"
      pe_signed "$tmp/$exe" || die "$exe in $(basename "$zip") has no Authenticode signature"
    done
  done
  for i in "${installers[@]}"; do
    [[ "$i" == *-setup.exe ]] || continue
    pe_signed "$dir/$i" || die "$i has no Authenticode signature"
  done
fi

if ((presence_only)); then
  echo "release $tag: ${#signed[@]} signed files and provenance present, checksums match"
  exit 0
fi

for f in "${signed[@]}"; do
  cosign_verify_blob "$dir/$f" || die "cosign signature invalid for $f"
done

for a in "${archives[@]}" "${installers[@]}"; do
  slsa-verifier verify-artifact "$dir/$a" \
    --provenance-path "$dir/$provenance" \
    --source-uri github.com/keylatch/keylatch \
    --source-tag "$tag" >/dev/null || die "SLSA provenance does not cover $a"
done

echo "release $tag: ${#signed[@]} signatures and provenance for ${#archives[@]} archives and ${#installers[@]} installers verified"
