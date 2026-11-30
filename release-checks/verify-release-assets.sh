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
#   --require-packages require the Linux .deb and .rpm packages even when the
#                      checksums file does not list them; without the flag they
#                      are required only when it does
# Env:   PROVENANCE_SOURCE  "tag" (default) or "main" for provenance produced
#                           by the attest workflow
set -euo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

presence_only=0
require_desktop=0
require_packages=0
while [[ "${1:-}" == --* ]]; do
  case "$1" in
    --presence-only) presence_only=1 ;;
    --require-desktop) require_desktop=1 ;;
    --require-packages) require_packages=1 ;;
    *) die "unknown flag: $1" ;;
  esac
  shift
done
usage="usage: verify-release-assets.sh [--presence-only] [--require-desktop] [--require-packages] <dir> <tag>"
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

# Desktop installers: any present must be signed, listed in the desktop
# checksums and covered by provenance; --require-desktop requires each kind.
installers=()
missing=()
for kind in '*.dmg' '*-setup.exe' '*.AppImage' '*.deb' '*.rpm'; do
  found=0
  for f in "$dir"/$kind; do
    [[ "${f#"$dir"/}" == keylatch_*_linux_* ]] && continue # CLI package, checked as an archive
    installers+=("${f#"$dir"/}")
    found=1
  done
  ((found || !require_desktop)) || missing+=("desktop installer $kind")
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

if ((presence_only)); then
  echo "release $tag: ${#signed[@]} signed files and provenance present, checksums match"
  exit 0
fi

for f in "${signed[@]}"; do
  cosign_verify_blob "$dir/$f" || die "cosign signature invalid for $f"
done

source_flag=(--source-tag "$tag")
[[ "${PROVENANCE_SOURCE:-tag}" == "main" ]] && source_flag=(--source-branch main)
for a in "${archives[@]}" "${installers[@]}"; do
  slsa-verifier verify-artifact "$dir/$a" \
    --provenance-path "$dir/$provenance" \
    --source-uri github.com/keylatch/keylatch \
    "${source_flag[@]}" >/dev/null || die "SLSA provenance does not cover $a"
done

echo "release $tag: ${#signed[@]} signatures and provenance for ${#archives[@]} archives and ${#installers[@]} installers verified"
