#!/usr/bin/env bash
# Downloads the macOS or Windows archive of a published release, checks the
# signed checksums the way installers/install.sh does, and unpacks it into a
# directory. Release candidates are not published to the Homebrew tap or the
# Scoop bucket, so the install smoke installs them from the archive instead.
#
# Usage: fetch-archive.sh <tag> <dest-dir>
set -euo pipefail

tag="${1:?usage: fetch-archive.sh <tag> <dest-dir>}"
dest="${2:?usage: fetch-archive.sh <tag> <dest-dir>}"
version="${tag#v}"

identity='^https://github\.com/keylatch/keylatch/\.github/workflows/release\.yml@refs/tags/v[0-9]+\.[0-9]+\.[0-9]+(-(alpha|beta|rc)\.[0-9]+)?$'
issuer='https://token.actions.githubusercontent.com'

case "$(uname -s)" in
  Darwin) os=darwin; ext=tar.gz ;;
  MINGW* | MSYS* | CYGWIN*) os=windows; ext=zip ;;
  *) echo "fetch-archive.sh: unsupported system $(uname -s)" >&2; exit 1 ;;
esac
case "$(uname -m)" in
  x86_64 | amd64) arch=amd64 ;;
  aarch64 | arm64) arch=arm64 ;;
  *) echo "fetch-archive.sh: unsupported architecture $(uname -m)" >&2; exit 1 ;;
esac

asset="keylatch_${version}_${os}_${arch}.${ext}"
sums="keylatch-${version}_checksums.txt"
base="https://github.com/keylatch/keylatch/releases/download/${tag}"

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
for f in "$asset" "$sums" "$sums.sig" "$sums.pem"; do
  curl -fsSL --proto '=https' --retry 3 -o "$work/$f" "$base/$f"
done

cosign verify-blob \
  --certificate-identity-regexp="$identity" \
  --certificate-oidc-issuer="$issuer" \
  --certificate "$work/$sums.pem" \
  --signature "$work/$sums.sig" \
  "$work/$sums" >/dev/null

# macOS ships a BSD sha256sum without --strict, so compare the digests here.
want="$(awk -v a="$asset" '$2 == a { print $1 }' "$work/$sums")"
if command -v shasum >/dev/null; then got="$(shasum -a 256 "$work/$asset")"; else got="$(sha256sum "$work/$asset")"; fi
got="${got%% *}"
[[ -n "$want" && "$want" == "$got" ]] || { echo "fetch-archive.sh: checksum mismatch or missing entry for $asset" >&2; exit 1; }

mkdir -p "$dest"
case "$ext" in
  tar.gz) tar -xzf "$work/$asset" -C "$dest" ;;
  # Git Bash on Windows has no unzip.
  zip) pwsh -NoProfile -Command "Expand-Archive -Force -LiteralPath '$(cygpath -w "$work/$asset")' -DestinationPath '$(cygpath -w "$dest")'" ;;
esac
